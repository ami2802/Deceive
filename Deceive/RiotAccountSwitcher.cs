using System;
using System.Diagnostics;
using System.Threading;
using System.Windows.Forms;

namespace Deceive;

/// <summary>
/// Prepares the live Riot Client session for a game launch, and saves the
/// currently signed-in session as a mapped profile from the tray menu.
/// </summary>
internal static class RiotAccountSwitcher
{
    internal enum PrepareResult
    {
        /// <summary>Correct account is in place (kept or restored). Proceed with launch.</summary>
        Ready,
        /// <summary>No usable saved session. Live state cleared for sign-in; launch bare client only.</summary>
        NeedsSignIn,
        /// <summary>User cancelled, or a hard failure after which launch should stop.</summary>
        Abort
    }

    /// <summary>
    /// Ensure the Riot session on disk matches the account mapped to <paramref name="game"/>.
    /// Riot processes must not be running afterward (caller launches the client).
    /// </summary>
    internal static PrepareResult PrepareForGame(LaunchGame game, bool clientWasAlreadyRunning)
    {
        var profile = RiotAccountProfileExtensions.ForLaunchGame(game);
        if (profile is null)
        {
            // LoR / Lion / bare client: no mapped account. Still close cleanly if needed.
            if (clientWasAlreadyRunning || Utils.IsClientRunning())
            {
                if (!CloseRiotForSessionWork(offerCancel: true))
                    return PrepareResult.Abort;
            }
            return PrepareResult.Ready;
        }

        var target = profile.Value;
        Trace.WriteLine($"Account switcher: preparing {target.DisplayName()} session for {game}");

        // Closing first flushes rotated tokens to disk before any snapshot/restore.
        // If the user already confirmed the startup "client is running" prompt, do not ask again.
        if (clientWasAlreadyRunning || Utils.IsClientRunning())
        {
            if (!CloseRiotForSessionWork(offerCancel: !clientWasAlreadyRunning))
                return PrepareResult.Abort;
        }

        try
        {
            // Already on the mapped account (stable PUUID / sub match): keep live tokens and
            // refresh the saved snapshot. Do NOT trust CurrentProfile alone — it goes stale if
            // the user signs into another account by hand, and would then overwrite the mapped
            // snapshot with the wrong account.
            if (RiotAccountStore.LiveSettingsHasTokens() && RiotAccountStore.LiveMatchesProfile(target))
            {
                Trace.WriteLine($"Account switcher: live session already matches {target.Id()} by account id; refreshing snapshot.");
                try
                {
                    RiotAccountStore.CaptureLiveSession(target);
                }
                catch (Exception ex)
                {
                    Trace.WriteLine($"Account switcher: refresh of current profile failed (non-fatal): {ex}");
                }
                return PrepareResult.Ready;
            }

            var health = RiotAccountStore.CheckSavedSessionHealth(target);
            if (health is not RiotAccountStore.SessionHealth.Valid)
            {
                ShowNeedsSignInDialog(target, health);

                try
                {
                    // Refresh any other mapped account that owns the live tokens before clearing.
                    BackupOutgoingIfPossible();
                    RiotAccountStore.ClearLiveSessionForLogin();
                }
                catch (Exception ex)
                {
                    Trace.WriteLine($"Account switcher: failed clearing live session for login: {ex}");
                }

                return PrepareResult.NeedsSignIn;
            }

            BackupOutgoingIfPossible();
            RiotAccountStore.RestoreSession(target);
            Trace.WriteLine($"Account switcher: restored {target.Id()} session.");
            return PrepareResult.Ready;
        }
        catch (Exception ex)
        {
            Trace.WriteLine($"Account switcher: prepare failed: {ex}");
            MessageBox.Show(
                "Deceive could not switch to the " + target.DisplayName() + " Riot account:\n\n" +
                ex.Message + "\n\n" +
                "The game will not be launched with the previous account. " +
                "Sign in again and save the account from the tray menu if needed.",
                StartupHandler.DeceiveTitle,
                MessageBoxButtons.OK,
                MessageBoxIcon.Error,
                MessageBoxDefaultButton.Button1
            );

            try
            {
                RiotAccountStore.ClearLiveSessionForLogin();
            }
            catch (Exception clearEx)
            {
                Trace.WriteLine($"Account switcher: clear after failure also failed: {clearEx}");
            }

            return PrepareResult.NeedsSignIn;
        }
    }

    /// <summary>
    /// Save the currently signed-in Riot session as the given profile.
    /// Closes Riot first so session tokens are flushed to disk, keeps Deceive alive,
    /// then relaunches the Riot Client if it was running.
    /// </summary>
    internal static bool SaveCurrentAs(RiotAccountProfile profile)
    {
        var result = MessageBox.Show(
            "Save the currently signed-in Riot account as the " + profile.DisplayName() + " account?\n\n" +
            "Riot Client and related games will be closed first so the saved session is up to date. " +
            "No password is stored — only Riot's encrypted Stay signed in session files are copied.",
            StartupHandler.DeceiveTitle,
            MessageBoxButtons.OKCancel,
            MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button1
        );
        if (result is not DialogResult.OK)
            return false;

        var riotWasRunning = Utils.IsClientRunning();

        if (!CloseRiotForSessionWork(offerCancel: false))
        {
            // If close failed, resume watching whatever is still running.
            StartupHandler.WatchRiotClient();
            MessageBox.Show(
                "Deceive could not close the Riot Client. Close it manually, then try saving again.",
                StartupHandler.DeceiveTitle,
                MessageBoxButtons.OK,
                MessageBoxIcon.Error,
                MessageBoxDefaultButton.Button1
            );
            return false;
        }

        // Brief settle so filesystem writes from a graceful quit are visible.
        Thread.Sleep(750);

        try
        {
            RiotAccountStore.CaptureLiveSession(profile);

            if (riotWasRunning)
            {
                var relaunched = StartupHandler.RelaunchRiotClientAfterSessionWork();
                StartupHandler.WatchRiotClient(relaunched);
            }
            else
            {
                StartupHandler.WatchRiotClient();
            }

            MessageBox.Show(
                "Saved the current sign-in as the " + profile.DisplayName() + " account.\n\n" +
                "This is stored under %APPDATA%\\Deceive\\accounts and survives quitting Deceive.\n" +
                "Launch " + profile.DisplayName() + " through Deceive to use it automatically.\n\n" +
                OtherProfileHint(profile) + "\n\n" +
                SavedAccountsSummary(),
                StartupHandler.DeceiveTitle,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information,
                MessageBoxDefaultButton.Button1
            );
            return true;
        }
        catch (Exception ex)
        {
            Trace.WriteLine($"Account switcher: save failed: {ex}");
            if (riotWasRunning)
            {
                var relaunched = StartupHandler.RelaunchRiotClientAfterSessionWork();
                StartupHandler.WatchRiotClient(relaunched);
            }
            else
            {
                StartupHandler.WatchRiotClient();
            }

            MessageBox.Show(
                "Could not save the " + profile.DisplayName() + " account:\n\n" + ex.Message,
                StartupHandler.DeceiveTitle,
                MessageBoxButtons.OK,
                MessageBoxIcon.Error,
                MessageBoxDefaultButton.Button1
            );
            return false;
        }
    }

    internal static void ClearSaved(RiotAccountProfile profile)
    {
        var result = MessageBox.Show(
            "Remove the saved " + profile.DisplayName() + " account session from Deceive?\n\n" +
            "This does not sign you out of Riot by itself; it only deletes Deceive's local copy.",
            StartupHandler.DeceiveTitle,
            MessageBoxButtons.OKCancel,
            MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button1
        );
        if (result is not DialogResult.OK)
            return;

        try
        {
            RiotAccountStore.ClearSavedProfile(profile);
            MessageBox.Show(
                "Cleared the saved " + profile.DisplayName() + " account.",
                StartupHandler.DeceiveTitle,
                MessageBoxButtons.OK,
                MessageBoxIcon.Information,
                MessageBoxDefaultButton.Button1
            );
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                "Could not clear the saved account:\n\n" + ex.Message,
                StartupHandler.DeceiveTitle,
                MessageBoxButtons.OK,
                MessageBoxIcon.Error,
                MessageBoxDefaultButton.Button1
            );
        }
    }

    private static void BackupOutgoingIfPossible()
    {
        if (!RiotAccountStore.LiveSettingsHasTokens())
            return;

        try
        {
            // Prefer matching by stable account id so a rotated refresh token still refreshes
            // the correct saved profile, and a hand-signed-in other account never overwrites it.
            var matched = RiotAccountStore.FindProfileMatchingLive();
            if (matched is not null)
            {
                Trace.WriteLine($"Account switcher: backing up outgoing {matched.Value.Id()} session (account id match).");
                RiotAccountStore.CaptureLiveSession(matched.Value);
                return;
            }

            // No stored AccountId yet (first runs / legacy mapping): only refresh CurrentProfile
            // when we also cannot prove a mismatch. Never invent a match from CurrentProfile alone
            // once an AccountId exists for that profile.
            var mapping = RiotAccountStore.LoadMapping();
            if (string.IsNullOrEmpty(mapping.CurrentProfile))
                return;

            RiotAccountProfile? outgoing = mapping.CurrentProfile.ToLowerInvariant() switch
            {
                "valorant" => RiotAccountProfile.Valorant,
                "league" => RiotAccountProfile.LeagueTft,
                _ => null
            };
            if (outgoing is null)
                return;

            mapping.Profiles.TryGetValue(outgoing.Value.Id(), out var meta);
            if (!string.IsNullOrEmpty(meta?.AccountId))
            {
                // Live identity missing or different — do not overwrite a known account's snapshot.
                Trace.WriteLine($"Account switcher: skipped outgoing backup; live session is not proven as {outgoing.Value.Id()}.");
                return;
            }

            Trace.WriteLine($"Account switcher: backing up outgoing {outgoing.Value.Id()} session (legacy CurrentProfile, no account id yet).");
            RiotAccountStore.CaptureLiveSession(outgoing.Value);
        }
        catch (Exception ex)
        {
            Trace.WriteLine($"Account switcher: outgoing backup failed: {ex}");
        }
    }

    /// <summary>
    /// Prefer a graceful Riot Client quit so session tokens are written to disk,
    /// then force-stop anything left (including TFT / games).
    /// </summary>
    internal static bool CloseRiotForSessionWork(bool offerCancel)
    {
        if (!Utils.IsClientRunning())
            return true;

        if (offerCancel)
        {
            var result = MessageBox.Show(
                "The Riot Client is currently running. Deceive needs to close it (and related games) " +
                "before switching accounts. Only one Riot account can be signed in at a time.\n\n" +
                "Continue?",
                StartupHandler.DeceiveTitle,
                MessageBoxButtons.OKCancel,
                MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button1
            );
            if (result is not DialogResult.OK)
                return false;
        }

        try
        {
            // Prevent ListenToRiotClientExit from treating this as a user quit and exiting Deceive.
            StartupHandler.SuppressRiotExitWatch();
            Utils.GracefulStopRiotClient(TimeSpan.FromSeconds(12));
            Utils.KillProcesses();
            // Allow disk flush / handle release after exit.
            Thread.Sleep(1500);
            return !Utils.IsClientRunning();
        }
        catch (Exception ex)
        {
            Trace.WriteLine($"Account switcher: close failed: {ex}");
            return false;
        }
    }

    internal static string StatusLabel(RiotAccountProfile profile)
    {
        var health = RiotAccountStore.CheckSavedSessionHealth(profile);
        var mapping = RiotAccountStore.LoadMapping();
        mapping.Profiles.TryGetValue(profile.Id(), out var meta);
        var when = string.IsNullOrEmpty(meta?.SavedAt) ? "" : " · " + FormatSavedAt(meta!.SavedAt!);
        return health switch
        {
            RiotAccountStore.SessionHealth.Valid => "saved" + when,
            RiotAccountStore.SessionHealth.Expired => "expired" + when,
            _ => "not saved"
        };
    }

    /// <summary>One-line summary for tray balloons and the game picker.</summary>
    internal static string SavedAccountsSummary()
    {
        return "VALORANT: " + StatusLabel(RiotAccountProfile.Valorant) +
               "  |  League / TFT: " + StatusLabel(RiotAccountProfile.LeagueTft);
    }

    private static void ShowNeedsSignInDialog(RiotAccountProfile target, RiotAccountStore.SessionHealth health)
    {
        var reason = health switch
        {
            RiotAccountStore.SessionHealth.Expired =>
                "The saved " + target.DisplayName() + " account session has expired.",
            _ =>
                "No saved " + target.DisplayName() + " account was found."
        };

        var other = target is RiotAccountProfile.Valorant
            ? RiotAccountProfile.LeagueTft
            : RiotAccountProfile.Valorant;
        var otherHealth = RiotAccountStore.CheckSavedSessionHealth(other);
        var otherNote = otherHealth is RiotAccountStore.SessionHealth.Valid
            ? "Your " + other.DisplayName() + " account is still saved and will be restored when you launch " +
              other.DisplayName() + ". It was not deleted.\n\n"
            : otherHealth is RiotAccountStore.SessionHealth.Expired
                ? "Your " + other.DisplayName() + " saved session is expired and needs to be saved again separately.\n\n"
                : "You also still need to save a " + other.DisplayName() + " account (each game family has its own save).\n\n";

        MessageBox.Show(
            reason + "\n\n" +
            otherNote +
            "Deceive will open the Riot Client sign-in screen (not " + target.DisplayName() + " on another account). " +
            "Sign in with Stay signed in, then use the tray menu: Riot Accounts → Save current as " +
            target.DisplayName() + " account.\n\n" +
            SavedAccountsSummary(),
            StartupHandler.DeceiveTitle,
            MessageBoxButtons.OK,
            MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button1
        );
    }

    private static string OtherProfileHint(RiotAccountProfile justSaved)
    {
        var other = justSaved is RiotAccountProfile.Valorant
            ? RiotAccountProfile.LeagueTft
            : RiotAccountProfile.Valorant;
        return RiotAccountStore.CheckSavedSessionHealth(other) is RiotAccountStore.SessionHealth.Valid
            ? "Your " + other.DisplayName() + " account is also saved."
            : "Reminder: " + other.DisplayName() + " still needs its own save before Deceive can restore it.";
    }

    private static string FormatSavedAt(string iso)
    {
        if (DateTimeOffset.TryParse(iso, out var dto))
            return dto.ToLocalTime().ToString("g");
        return iso;
    }
}
