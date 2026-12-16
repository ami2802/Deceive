namespace Deceive;

/// <summary>
/// Fixed local profiles: one Riot account for VALORANT, one shared by League and TFT.
/// </summary>
internal enum RiotAccountProfile
{
    Valorant,
    LeagueTft
}

internal static class RiotAccountProfileExtensions
{
    internal static string Id(this RiotAccountProfile profile) => profile switch
    {
        RiotAccountProfile.Valorant => "valorant",
        RiotAccountProfile.LeagueTft => "league",
        _ => throw new System.ArgumentOutOfRangeException(nameof(profile))
    };

    internal static string DisplayName(this RiotAccountProfile profile) => profile switch
    {
        RiotAccountProfile.Valorant => "VALORANT",
        RiotAccountProfile.LeagueTft => "League / TFT",
        _ => throw new System.ArgumentOutOfRangeException(nameof(profile))
    };

    internal static RiotAccountProfile? ForLaunchGame(LaunchGame game) => game switch
    {
        LaunchGame.VALORANT => RiotAccountProfile.Valorant,
        LaunchGame.LoL => RiotAccountProfile.LeagueTft,
        LaunchGame.TeamfightTactics => RiotAccountProfile.LeagueTft,
        _ => null
    };
}
