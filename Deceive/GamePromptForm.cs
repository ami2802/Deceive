using System;
using System.Windows.Forms;

namespace Deceive;

internal partial class GamePromptForm : Form
{
    internal static LaunchGame SelectedGame = LaunchGame.Auto;

    internal GamePromptForm() => InitializeComponent();

    private void OnFormLoad(object sender, EventArgs e)
    {
        Text = StartupHandler.DeceiveTitle;
        // Make it obvious which game families already have a saved Riot account.
        label1.AutoSize = false;
        label1.Location = new System.Drawing.Point(10, 4);
        label1.Size = new System.Drawing.Size(450, 24);
        label1.Text = "Launch a game  ·  " + RiotAccountSwitcher.SavedAccountsSummary();
    }

    private void OnLoLLaunch(object sender, EventArgs e) => HandleLaunchChoiceAsync(LaunchGame.LoL);

    private void OnLoRLaunch(object sender, EventArgs e) => HandleLaunchChoiceAsync(LaunchGame.LoR);

    private void OnValorantLaunch(object sender, EventArgs e) => HandleLaunchChoiceAsync(LaunchGame.VALORANT);

    private void OnLionLaunch(object sender, EventArgs e) => HandleLaunchChoiceAsync(LaunchGame.Lion);

    private void OnTFTLaunch(object sender, EventArgs e) => HandleLaunchChoiceAsync(LaunchGame.TeamfightTactics);

    private void OnRiotClientLaunch(object sender, EventArgs e) => HandleLaunchChoiceAsync(LaunchGame.RiotClient);

    private void HandleLaunchChoiceAsync(LaunchGame game)
    {
        if (checkboxRemember.Checked)
            Persistence.SetDefaultLaunchGame(game);

        SelectedGame = game;
        DialogResult = DialogResult.OK;
    }
}
