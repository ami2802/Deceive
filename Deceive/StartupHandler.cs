using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Deceive;

internal static class StartupHandler
{
    public static string DeceiveTitle => "Deceive " + Utils.DeceiveVersion;

    /// <summary>
    /// When true, Riot Client exits are expected (save/switch/restart) and must not
    /// tear down Deceive. Cleared when we attach a fresh exit watcher.
    /// </summary>
    private static volatile bool SuppressRiotClientExitWatch;

    private static string? MonitoredRiotClientPath;
    private static string? MonitoredRiotClientProxyArgs;

    // Arguments are parsed through System.CommandLine.DragonFruit.
    /// <param name="args">The game to be launched, or automatically determined if not passed.</param>
    /// <param name="gamePatchline">The patchline to be used for launching the game.</param>
    /// <param name="riotClientParams">Any extra parameters to be passed to the Riot Client.</param>
    /// <param name="gameParams">Any extra parameters to be passed to the launched game.</param>
    [STAThread]
    public static async Task Main(LaunchGame args = LaunchGame.Auto, string gamePatchline = "live", string? riotClientParams = null, string? gameParams = null)
    {
        AppDomain.CurrentDomain.UnhandledException += CurrentDomainOnUnhandledException;
        Application.EnableVisualStyles();
        Trace.Listeners.Add(new ConsoleTraceListener());
        
        Trace.WriteLine($"{DeceiveTitle} starting with arguments:\n" +
                        $"LaunchGame: {args}\n" +
                        $"GamePatchline: {gamePatchline}\n" +
                        $"RiotClientParams: {riotClientParams}\n" +
                        $"GameParams: {gameParams}");

        try
        {
            await StartDeceiveAsync(args, gamePatchline, riotClientParams, gameParams);
        }
        catch (Exception ex)
        {
            Trace.WriteLine(ex);
            // Show some kind of message so that Deceive doesn't just disappear.
            MessageBox.Show(
                "Deceive encountered an error and couldn't properly initialize itself. " +
                "Please contact the creator through GitHub (https://github.com/molenzwiebel/Deceive) or Discord.\n\n" + ex,
                DeceiveTitle,
                MessageBoxButtons.OK,
                MessageBoxIcon.Error,
                MessageBoxDefaultButton.Button1
            );
        }
    }

    /// Actual main function. Wrapped into a separate function so we can catch exceptions.
    private static async Task StartDeceiveAsync(LaunchGame game, string gamePatchline, string? riotClientParams, string? gameParams)
    {
        var clientWasRunning = Utils.IsClientRunning() && !(riotClientParams?.Contains("allow-multiple-clients") ?? false);

        // Note: we no longer force-kill here immediately. Account switching needs a graceful
        // Riot Client quit first so Stay signed in tokens are flushed. Closing happens after
        // the game is chosen, inside RiotAccountSwitcher.PrepareForGame.

        if (clientWasRunning)
        {
            var result = MessageBox.Show(
                "The Riot Client is currently running. In order to mask your online status (and switch Riot accounts per game), " +
                "the Riot Client needs to be started by Deceive. " +
                "Do you want Deceive to stop the Riot Client and games launched by it, so that it can restart with the proper configuration?",
                DeceiveTitle,
                MessageBoxButtons.OKCancel,
                MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button1
            );

            if (result is not DialogResult.OK)
                return;
        }

        try
        {
            File.WriteAllText(Path.Combine(Persistence.DataDir, "debug.log"), string.Empty);
            Trace.Listeners.Add(new TextWriterTraceListener(Path.Combine(Persistence.DataDir, "debug.log")));
            Debug.AutoFlush = true;
            Trace.WriteLine(DeceiveTitle);
        }
        catch
        {
            // ignored; just don't save logs if file is already being accessed
        }

        // if we can't resolve deceive-localhost.molenzwiebel.xyz to 127.0.0.1, boom
        Utils.EnsureLocalhostResolution();

        // Step 0: Check for updates in the background.
        _ = Utils.CheckForUpdatesAsync();

        // Step 1: Open a port for our chat proxy, so we can patch chat port into clientconfig.
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Trace.WriteLine($"Chat proxy listening on port {port}");

        // Step 2: Find the Riot Client.
        var riotClientPath = Utils.GetRiotClientPath();

        // If the riot client doesn't exist, the user is either severely outdated or has a bugged install.
        if (riotClientPath is null)
        {
            MessageBox.Show(
                "Deceive was unable to find the path to the Riot Client. Usually this can be resolved by launching any Riot Games game once, then launching Deceive again. " +
                "If this does not resolve the issue, please file a bug report through GitHub (https://github.com/molenzwiebel/Deceive) or Discord.",
                DeceiveTitle,
                MessageBoxButtons.OK,
                MessageBoxIcon.Error,
                MessageBoxDefaultButton.Button1
            );

            return;
        }

        // If launching "auto", use the persisted launch game (which defaults to prompt).
        // A remembered non-Prompt value skips the picker — log that so tray-save sessions
        // are not confused with a different game choice.
        if (game is LaunchGame.Auto)
        {
            game = Persistence.GetDefaultLaunchGame();
            Trace.WriteLine($"LaunchGame.Auto resolved to persisted default: {game}");
        }

        // If prompt, display dialog.
        if (game is LaunchGame.Prompt)
        {
            new GamePromptForm().ShowDialog();
            game = GamePromptForm.SelectedGame;
            Trace.WriteLine($"Game prompt selected: {game}");
        }

        // If we don't have a concrete game by now, the user has cancelled and nothing we can do.
        if (game is LaunchGame.Prompt or LaunchGame.Auto)
            return;

        // Step 2b: Restore the Riot account mapped to this game (Valorant vs League/TFT).
        var prepare = RiotAccountSwitcher.PrepareForGame(game, clientWasRunning);
        if (prepare is RiotAccountSwitcher.PrepareResult.Abort)
            return;

        var launchProduct = game switch
        {
            LaunchGame.LoL => "league_of_legends",
            LaunchGame.TeamfightTactics => "teamfighttactics",
            LaunchGame.LoR => "bacon",
            LaunchGame.VALORANT => "valorant",
            LaunchGame.Lion => "lion",
            LaunchGame.RiotClient => null,
            var x => throw new Exception("Unexpected LaunchGame: " + x)
        };

        // Missing/expired mapped session: open the client for sign-in without launching the game
        // on the wrong account.
        if (prepare is RiotAccountSwitcher.PrepareResult.NeedsSignIn)
            launchProduct = null;

        // Step 3: Start proxy web server for clientconfig
        var proxyServer = new ConfigProxy(port);
        
        // Step 4: fetch certificate for MITM
        var serverCertificate = await Utils.GetProxyCertificateAsync();
        if (serverCertificate is null)
        {
            MessageBox.Show(
                "Deceive was unable to obtain a necessary security certificate for intercepting and modifying the chat connection. This normally happens when there's " +
                "a problem with the server that provides the certificate, but it can also be caused by network issues on your end. Please check if there's a new version" +
                " of Deceive available, check your network connection, or contact the creator through GitHub (https://github.com/molenzwiebel/Deceive) or Discord.",
                DeceiveTitle,
                MessageBoxButtons.OK,
                MessageBoxIcon.Error,
                MessageBoxDefaultButton.Button1
            );

            return;
        }

        // Step 5: Launch Riot Client (+game)
        var startArgs = new ProcessStartInfo { FileName = riotClientPath, Arguments = $"--client-config-url=\"http://127.0.0.1:{proxyServer.ConfigPort}\"" };

        if (launchProduct is not null)
            startArgs.Arguments += $" --launch-product={launchProduct} --launch-patchline={gamePatchline} --allow-direct-launch";

        if (riotClientParams is not null)
            startArgs.Arguments += $" {riotClientParams}";

        if (gameParams is not null)
            startArgs.Arguments += $" -- {gameParams}";

        Trace.WriteLine($"About to launch Riot Client with parameters:\n{startArgs.Arguments}");
        // Remember the Deceive proxy args so a tray account-save can relaunch the client
        // without dropping chat masking.
        MonitoredRiotClientPath = riotClientPath;
        MonitoredRiotClientProxyArgs = $"--client-config-url=\"http://127.0.0.1:{proxyServer.ConfigPort}\"";
        if (riotClientParams is not null)
            MonitoredRiotClientProxyArgs += $" {riotClientParams}";

        var riotClient = Process.Start(startArgs);
        // Kill Deceive when Riot Client has exited, so no ghost Deceive exists.
        // (Exits that Deceive itself caused for session work are ignored — see SuppressRiotExitWatch.)
        if (riotClient is not null)
            ListenToRiotClientExit(riotClient);

        var mainController = new MainController();

        // Step 6: Get chat server and port for this player by listening to event from ConfigProxy.
        var servingClients = false;
        proxyServer.PatchedChatServer += (_, args) =>
        {
            Trace.WriteLine($"The original chat server details were {args.ChatHost}:{args.ChatPort}");

            // Step 7: Start serving incoming connections and proxy them!
            if (servingClients)
                return;
            servingClients = true;
            if (args.ChatHost is not null)
            {
                mainController.StartServingClients(listener, serverCertificate, args.ChatHost, args.ChatPort);
            }
        };

        // Loop infinitely and handle window messages/tray icon.
        Application.Run(mainController);
    }

    private static void CurrentDomainOnUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        // Log all unhandled exceptions
        Trace.WriteLine(e.ExceptionObject as Exception);
        Trace.WriteLine(Environment.StackTrace);
    }

    /// <summary>
    /// Tell the exit watcher that Deceive is about to close the Riot Client on purpose
    /// (account save/switch, restart, quit). Without this, ListenToRiotClientExit would
    /// Environment.Exit after ~3s and look like Deceive "crashed" with the client.
    /// </summary>
    internal static void SuppressRiotExitWatch()
    {
        SuppressRiotClientExitWatch = true;
        Trace.WriteLine("Riot Client exit watch suppressed (Deceive-managed close).");
    }

    /// <summary>
    /// Monitor <paramref name="riotClientProcess"/> (or the currently running client) again.
    /// Clears the suppress flag so a later user quit still ends Deceive.
    /// </summary>
    internal static void WatchRiotClient(Process? riotClientProcess = null)
    {
        var process = riotClientProcess ?? Utils.GetRiotClientProcess();
        if (process is null)
        {
            SuppressRiotClientExitWatch = false;
            Trace.WriteLine("No Riot Client to watch; exit watch left inactive.");
            return;
        }

        ListenToRiotClientExit(process);
    }

    /// <summary>
    /// Start the Riot Client again under Deceive's proxy after a managed close (e.g. tray save).
    /// Does not auto-launch a game product — just the client with Stay signed in restored on disk.
    /// </summary>
    internal static Process? RelaunchRiotClientAfterSessionWork()
    {
        var path = MonitoredRiotClientPath ?? Utils.GetRiotClientPath();
        if (path is null)
        {
            Trace.WriteLine("Cannot relaunch Riot Client: path unknown.");
            return null;
        }

        var args = MonitoredRiotClientProxyArgs ?? string.Empty;
        Trace.WriteLine($"Relaunching Riot Client after session work:\n{args}");
        try
        {
            return Process.Start(new ProcessStartInfo { FileName = path, Arguments = args });
        }
        catch (Exception ex)
        {
            Trace.WriteLine($"Failed to relaunch Riot Client: {ex}");
            return null;
        }
    }

    private static void ListenToRiotClientExit(Process riotClientProcess)
    {
        // Attaching a watcher means we are back in normal "user quit ends Deceive" mode.
        SuppressRiotClientExitWatch = false;

        riotClientProcess.EnableRaisingEvents = true;
        riotClientProcess.Exited += async (_, _) =>
        {
            Trace.WriteLine("Detected Riot Client exit.");
            if (SuppressRiotClientExitWatch)
            {
                Trace.WriteLine("Ignoring Riot Client exit (Deceive-managed close).");
                return;
            }

            await Task.Delay(3000); // wait for a bit to ensure this is not a relaunch triggered by the RC

            if (SuppressRiotClientExitWatch)
            {
                Trace.WriteLine("Ignoring Riot Client exit after wait (Deceive-managed close).");
                return;
            }

            var newProcess = Utils.GetRiotClientProcess();
            if (newProcess is not null)
            {
                Trace.WriteLine("A new Riot Client process spawned, monitoring that for exits.");
                ListenToRiotClientExit(newProcess);
            }
            else
            {
                Trace.WriteLine("No new clients spawned after waiting, killing ourselves.");
                Environment.Exit(0);
            }
        };
    }
}