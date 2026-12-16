using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace Deceive;

/// <summary>
/// Encrypted on-disk snapshots of Riot Client "Stay signed in" session files.
/// No passwords are stored — only DPAPI-protected copies of Riot's own session data.
/// </summary>
internal static class RiotAccountStore
{
    private const string EncryptedHeader = "DECEIVE1";
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("Deceive.RiotAccountSwitcher.v1");
    private static readonly TimeSpan ExpiryGrace = TimeSpan.FromDays(1);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    internal static string AccountsRoot => Path.Combine(Persistence.DataDir, "accounts");
    private static string MappingPath => Path.Combine(AccountsRoot, "mapping.json");

    private static readonly SnapshotItem[] Items =
    {
        new("RiotGamesPrivateSettings.yaml",
            () => Path.Combine(LocalAppData, "Riot Games", "Riot Client", "Data", "RiotGamesPrivateSettings.yaml"),
            SnapshotKind.File, required: true),
        new("LeagueRiotGamesPrivateSettings.yaml",
            () => Path.Combine(LocalAppData, "Riot Games", "League of Legends", "Data", "RiotGamesPrivateSettings.yaml"),
            SnapshotKind.File, required: false),
        new("Sessions",
            () => Path.Combine(LocalAppData, "Riot Games", "Riot Client", "Data", "Sessions"),
            SnapshotKind.Directory, required: false),
        new("RiotClientConfig",
            () => Path.Combine(LocalAppData, "Riot Games", "Riot Client", "Config"),
            SnapshotKind.Directory, required: false, ignoredNames: new[] { "lockfile" }),
        new("InstallConfig",
            () =>
            {
                var client = Utils.GetRiotClientPath();
                return client is null ? null : Path.Combine(Path.GetDirectoryName(client)!, "Config");
            },
            SnapshotKind.Directory, required: false),
        new("RiotMetadata",
            () => Path.Combine(ProgramData, "Riot Games", "Metadata", "Riot Client"),
            SnapshotKind.Directory, required: false)
    };

    private static string LocalAppData =>
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    private static string ProgramData =>
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

    internal static string ProfileDir(RiotAccountProfile profile) =>
        Path.Combine(AccountsRoot, profile.Id());

    internal static AccountMapping LoadMapping()
    {
        try
        {
            if (!File.Exists(MappingPath))
                return new AccountMapping();
            var json = File.ReadAllText(MappingPath);
            return JsonSerializer.Deserialize<AccountMapping>(json, JsonOptions) ?? new AccountMapping();
        }
        catch (Exception ex)
        {
            Trace.WriteLine($"Failed to read account mapping: {ex}");
            return new AccountMapping();
        }
    }

    internal static void SaveMapping(AccountMapping mapping)
    {
        Directory.CreateDirectory(AccountsRoot);
        File.WriteAllText(MappingPath, JsonSerializer.Serialize(mapping, JsonOptions));
    }

    internal static bool HasSavedSession(RiotAccountProfile profile)
    {
        var settings = Path.Combine(ProfileDir(profile), Items[0].SnapshotName + ".bin");
        return File.Exists(settings);
    }

    internal static bool LiveSettingsHasTokens()
    {
        var path = Items[0].ResolveLivePath();
        if (path is null || !File.Exists(path))
            return false;
        try
        {
            return SettingsHaveRefreshToken(File.ReadAllText(path));
        }
        catch
        {
            return false;
        }
    }

    internal static string? LiveFingerprint()
    {
        var path = Items[0].ResolveLivePath();
        if (path is null || !File.Exists(path))
            return null;
        try
        {
            return FingerprintFromSettings(File.ReadAllText(path));
        }
        catch
        {
            return null;
        }
    }

    internal static SessionHealth CheckSavedSessionHealth(RiotAccountProfile profile)
    {
        if (!HasSavedSession(profile))
            return SessionHealth.Missing;

        try
        {
            var path = Path.Combine(ProfileDir(profile), Items[0].SnapshotName + ".bin");
            var plain = DecryptBytes(File.ReadAllBytes(path));
            var text = Encoding.UTF8.GetString(plain);
            if (!SettingsHaveRefreshToken(text))
                return SessionHealth.Missing;
            return IsSessionExpired(text) ? SessionHealth.Expired : SessionHealth.Valid;
        }
        catch (Exception ex)
        {
            Trace.WriteLine($"Could not read saved session for {profile.Id()}: {ex}");
            return SessionHealth.Missing;
        }
    }

    /// <summary>
    /// Copy the live Riot session into an encrypted snapshot for the given profile.
    /// Call only after the Riot Client has exited gracefully so tokens are flushed.
    /// </summary>
    internal static void CaptureLiveSession(RiotAccountProfile profile)
    {
        if (!LiveSettingsHasTokens())
            throw new InvalidOperationException(
                "No signed-in Riot session was found on disk. Sign in with \"Stay signed in\", then save again.");

        var staging = ProfileDir(profile) + ".staging";
        var finalDir = ProfileDir(profile);
        if (Directory.Exists(staging))
            Directory.Delete(staging, true);
        Directory.CreateDirectory(staging);

        try
        {
            var captured = false;
            foreach (var item in Items)
            {
                var live = item.ResolveLivePath();
                if (live is null || !PathExists(live))
                {
                    if (item.Required)
                        throw new InvalidOperationException($"Required session file missing: {item.SnapshotName}");
                    continue;
                }

                var target = Path.Combine(staging, item.SnapshotName);
                if (item.Kind == SnapshotKind.File)
                {
                    EncryptCopyFile(live, target + ".bin");
                    captured = true;
                }
                else
                {
                    EncryptCopyDirectory(live, target, item.IgnoredNames);
                    captured = true;
                }
            }

            if (!captured)
                throw new InvalidOperationException("No Riot session data was found to save.");

            if (Directory.Exists(finalDir))
                Directory.Delete(finalDir, true);
            Directory.Move(staging, finalDir);

            var mapping = LoadMapping();
            mapping.Profiles[profile.Id()] = new ProfileMeta
            {
                SavedAt = DateTimeOffset.UtcNow.ToString("o"),
                Fingerprint = LiveFingerprint()
            };
            mapping.CurrentProfile = profile.Id();
            SaveMapping(mapping);
        }
        catch
        {
            if (Directory.Exists(staging))
            {
                try { Directory.Delete(staging, true); } catch { /* ignore */ }
            }
            throw;
        }
    }

    /// <summary>
    /// Restore a saved snapshot over the live Riot session paths.
    /// </summary>
    internal static void RestoreSession(RiotAccountProfile profile)
    {
        var health = CheckSavedSessionHealth(profile);
        if (health is SessionHealth.Missing)
            throw new InvalidOperationException(
                $"No saved {profile.DisplayName()} session was found. Sign in and use the tray menu to save that account.");
        if (health is SessionHealth.Expired)
            throw new InvalidOperationException(
                $"The saved {profile.DisplayName()} session has expired. Sign in again and save that account from the tray menu.");

        var snapshotDir = ProfileDir(profile);
        var rollback = AccountsRoot + ".live-rollback";
        if (Directory.Exists(rollback))
            Directory.Delete(rollback, true);
        Directory.CreateDirectory(rollback);

        try
        {
            // Backup live state for rollback.
            foreach (var item in Items)
            {
                var live = item.ResolveLivePath();
                if (live is null || !PathExists(live))
                    continue;
                var backupTarget = Path.Combine(rollback, item.SnapshotName);
                CopyPathRaw(live, backupTarget, item.IgnoredNames);
            }

            ClearLiveSession();

            foreach (var item in Items)
            {
                var live = item.ResolveLivePath();
                if (live is null)
                    continue;

                if (item.Kind == SnapshotKind.File)
                {
                    var source = Path.Combine(snapshotDir, item.SnapshotName + ".bin");
                    if (!File.Exists(source))
                    {
                        if (item.Required)
                            throw new InvalidOperationException($"Snapshot missing required file {item.SnapshotName}");
                        continue;
                    }
                    DecryptCopyFile(source, live);
                }
                else
                {
                    var source = Path.Combine(snapshotDir, item.SnapshotName);
                    if (!Directory.Exists(source))
                        continue;
                    DecryptCopyDirectory(source, live, item.IgnoredNames);
                }
            }

            var mapping = LoadMapping();
            mapping.CurrentProfile = profile.Id();
            if (mapping.Profiles.TryGetValue(profile.Id(), out var meta))
                meta.Fingerprint = LiveFingerprint() ?? meta.Fingerprint;
            SaveMapping(mapping);
        }
        catch
        {
            try
            {
                ClearLiveSession();
                foreach (var item in Items)
                {
                    var backup = Path.Combine(rollback, item.SnapshotName);
                    var live = item.ResolveLivePath();
                    if (live is null || !PathExists(backup))
                        continue;
                    CopyPathRaw(backup, live, item.IgnoredNames);
                }
            }
            catch (Exception rollbackEx)
            {
                Trace.WriteLine($"Rollback after failed restore also failed: {rollbackEx}");
            }
            throw;
        }
        finally
        {
            try
            {
                if (Directory.Exists(rollback))
                    Directory.Delete(rollback, true);
            }
            catch { /* ignore */ }
        }
    }

    /// <summary>
    /// Remove live session files so the Riot Client opens on the sign-in screen
    /// instead of silently using another account. Keeps the trusted-device cookie when possible.
    /// </summary>
    internal static void ClearLiveSessionForLogin()
    {
        foreach (var item in Items)
        {
            // Keep install config / metadata; reset auth-related items only.
            if (item.SnapshotName is "InstallConfig" or "RiotMetadata")
                continue;

            var live = item.ResolveLivePath();
            if (live is null || !PathExists(live))
                continue;

            if (item.SnapshotName.EndsWith("PrivateSettings.yaml", StringComparison.OrdinalIgnoreCase)
                && File.Exists(live))
            {
                ResetSettingsKeepingDeviceCookie(live);
            }
            else
            {
                DeletePath(live);
            }
        }

        var mapping = LoadMapping();
        mapping.CurrentProfile = null;
        SaveMapping(mapping);
    }

    internal static void ClearLiveSession()
    {
        foreach (var item in Items)
        {
            var live = item.ResolveLivePath();
            if (live is null)
                continue;
            DeletePath(live);
        }
    }

    internal static void ClearSavedProfile(RiotAccountProfile profile)
    {
        var dir = ProfileDir(profile);
        if (Directory.Exists(dir))
            Directory.Delete(dir, true);

        var mapping = LoadMapping();
        mapping.Profiles.Remove(profile.Id());
        if (string.Equals(mapping.CurrentProfile, profile.Id(), StringComparison.OrdinalIgnoreCase))
            mapping.CurrentProfile = null;
        SaveMapping(mapping);
    }

    internal static bool IsCurrentProfile(RiotAccountProfile profile)
    {
        var mapping = LoadMapping();
        return string.Equals(mapping.CurrentProfile, profile.Id(), StringComparison.OrdinalIgnoreCase);
    }

    internal static bool LiveMatchesProfile(RiotAccountProfile profile)
    {
        var mapping = LoadMapping();
        if (!mapping.Profiles.TryGetValue(profile.Id(), out var meta) || string.IsNullOrEmpty(meta.Fingerprint))
            return false;
        var live = LiveFingerprint();
        return live is not null && string.Equals(live, meta.Fingerprint, StringComparison.OrdinalIgnoreCase);
    }

    internal static string? FingerprintFromSettings(string contents)
    {
        var token = ExtractYamlValue(contents, "refresh_token");
        if (string.IsNullOrWhiteSpace(token) || token is "''" or "\"\"" or "~" or "null")
            return null;
        using var sha = SHA256.Create();
        var hash = sha.ComputeHash(Encoding.UTF8.GetBytes(token.Trim().Trim('"', '\'')));
        return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
    }

    internal static bool SettingsHaveRefreshToken(string contents)
    {
        var token = ExtractYamlValue(contents, "refresh_token");
        return !string.IsNullOrWhiteSpace(token) && token is not ("''" or "\"\"" or "~" or "null");
    }

    internal static bool IsSessionExpired(string contents)
    {
        var created = ExtractYamlLong(contents, "last_token_creation_time");
        var windowSeconds = ExtractYamlLong(contents, "max_duration_between_restores");
        if (created is null or <= 0 || windowSeconds is null or <= 0)
            return false; // unknown → not treated as expired

        var createdMs = created.Value < 10_000_000_000L ? created.Value * 1000 : created.Value;
        var deadline = DateTimeOffset.FromUnixTimeMilliseconds(createdMs)
            .AddSeconds(windowSeconds.Value)
            .Add(ExpiryGrace);
        return DateTimeOffset.UtcNow > deadline;
    }

    private static string? ExtractYamlValue(string contents, string key)
    {
        var pattern = $@"^\s*{Regex.Escape(key)}\s*:\s*(.*?)\s*(?:#.*)?$";
        foreach (Match match in Regex.Matches(contents, pattern, RegexOptions.Multiline))
        {
            var value = match.Groups[1].Value.Trim();
            if (!string.IsNullOrEmpty(value))
                return value;
        }
        return null;
    }

    private static long? ExtractYamlLong(string contents, string key)
    {
        var raw = ExtractYamlValue(contents, key);
        if (raw is null)
            return null;
        raw = raw.Trim().Trim('"', '\'');
        return long.TryParse(raw, out var n) ? n : null;
    }

    private static void ResetSettingsKeepingDeviceCookie(string path)
    {
        try
        {
            var contents = File.ReadAllText(path);
            var block = ExtractDeviceBlock(contents);
            if (block is not null)
                File.WriteAllText(path, block);
            else
                File.Delete(path);
        }
        catch
        {
            DeletePath(path);
        }
    }

    private static string? ExtractDeviceBlock(string contents)
    {
        var sb = new StringBuilder();
        var inside = false;
        foreach (var rawLine in contents.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            if (line.Length > 0 && !char.IsWhiteSpace(line[0]) && line.Contains(':'))
            {
                var key = line.Split(':')[0].Trim();
                inside = key == "rso-authenticator";
            }
            if (inside && !string.IsNullOrWhiteSpace(line))
                sb.AppendLine(line);
        }
        return sb.Length == 0 ? null : sb.ToString();
    }

    private static void EncryptCopyFile(string source, string target)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var plain = File.ReadAllBytes(source);
        File.WriteAllBytes(target, EncryptBytes(plain));
    }

    private static void DecryptCopyFile(string source, string target)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var plain = DecryptBytes(File.ReadAllBytes(source));
        File.WriteAllBytes(target, plain);
    }

    private static void EncryptCopyDirectory(string source, string target, string[] ignoredNames)
    {
        Directory.CreateDirectory(target);
        foreach (var file in Directory.GetFiles(source, "*", SearchOption.AllDirectories))
        {
            var name = Path.GetFileName(file);
            if (ignoredNames.Any(n => n.Equals(name, StringComparison.OrdinalIgnoreCase)))
                continue;
            var relative = GetRelativePath(source, file);
            var dest = Path.Combine(target, relative) + ".bin";
            EncryptCopyFile(file, dest);
        }
    }

    private static void DecryptCopyDirectory(string source, string target, string[] ignoredNames)
    {
        if (Directory.Exists(target))
            Directory.Delete(target, true);
        Directory.CreateDirectory(target);

        foreach (var file in Directory.GetFiles(source, "*", SearchOption.AllDirectories))
        {
            var name = Path.GetFileName(file);
            if (ignoredNames.Any(n => n.Equals(name, StringComparison.OrdinalIgnoreCase)))
                continue;
            var relative = GetRelativePath(source, file);
            if (relative.EndsWith(".bin", StringComparison.OrdinalIgnoreCase))
                relative = relative.Substring(0, relative.Length - 4);
            var dest = Path.Combine(target, relative);
            DecryptCopyFile(file, dest);
        }
    }

    private static void CopyPathRaw(string source, string target, string[] ignoredNames)
    {
        if (File.Exists(source))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(source, target, true);
            return;
        }

        if (!Directory.Exists(source))
            return;

        Directory.CreateDirectory(target);
        foreach (var file in Directory.GetFiles(source, "*", SearchOption.AllDirectories))
        {
            var name = Path.GetFileName(file);
            if (ignoredNames.Any(n => n.Equals(name, StringComparison.OrdinalIgnoreCase)))
                continue;
            var dest = Path.Combine(target, GetRelativePath(source, file));
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            File.Copy(file, dest, true);
        }
    }

    private static byte[] EncryptBytes(byte[] plain)
    {
        var protectedBytes = ProtectedData.Protect(plain, DpapiEntropy, DataProtectionScope.CurrentUser);
        var header = Encoding.ASCII.GetBytes(EncryptedHeader);
        var result = new byte[header.Length + protectedBytes.Length];
        Buffer.BlockCopy(header, 0, result, 0, header.Length);
        Buffer.BlockCopy(protectedBytes, 0, result, header.Length, protectedBytes.Length);
        return result;
    }

    private static byte[] DecryptBytes(byte[] data)
    {
        var header = Encoding.ASCII.GetBytes(EncryptedHeader);
        if (data.Length < header.Length || !HeaderEquals(data, header))
            throw new InvalidOperationException("Saved session is not a valid Deceive encrypted snapshot.");
        var cipher = new byte[data.Length - header.Length];
        Buffer.BlockCopy(data, header.Length, cipher, 0, cipher.Length);
        return ProtectedData.Unprotect(cipher, DpapiEntropy, DataProtectionScope.CurrentUser);
    }

    private static bool HeaderEquals(byte[] data, byte[] header)
    {
        for (var i = 0; i < header.Length; i++)
        {
            if (data[i] != header[i])
                return false;
        }
        return true;
    }

    private static bool PathExists(string path) => File.Exists(path) || Directory.Exists(path);

    private static void DeletePath(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
            else if (Directory.Exists(path))
                Directory.Delete(path, true);
        }
        catch (Exception ex)
        {
            Trace.WriteLine($"Could not delete {path}: {ex.Message}");
            throw;
        }
    }

    // net472 has no Path.GetRelativePath
    private static string GetRelativePath(string relativeTo, string path)
    {
        var fromUri = new Uri(AppendDirectorySeparator(Path.GetFullPath(relativeTo)));
        var toUri = new Uri(Path.GetFullPath(path));
        var relative = fromUri.MakeRelativeUri(toUri).ToString().Replace('/', Path.DirectorySeparatorChar);
        return Uri.UnescapeDataString(relative);
    }

    private static string AppendDirectorySeparator(string path) =>
        path.EndsWith(Path.DirectorySeparatorChar.ToString()) ? path : path + Path.DirectorySeparatorChar;

    private enum SnapshotKind { File, Directory }

    private sealed class SnapshotItem
    {
        internal SnapshotItem(string snapshotName, Func<string?> resolveLivePath, SnapshotKind kind,
            bool required, string[]? ignoredNames = null)
        {
            SnapshotName = snapshotName;
            ResolveLivePath = resolveLivePath;
            Kind = kind;
            Required = required;
            IgnoredNames = ignoredNames ?? Array.Empty<string>();
        }

        internal string SnapshotName { get; }
        internal Func<string?> ResolveLivePath { get; }
        internal SnapshotKind Kind { get; }
        internal bool Required { get; }
        internal string[] IgnoredNames { get; }
    }

    internal enum SessionHealth { Missing, Expired, Valid }

    internal sealed class AccountMapping
    {
        public string? CurrentProfile { get; set; }
        public Dictionary<string, ProfileMeta> Profiles { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    internal sealed class ProfileMeta
    {
        public string? SavedAt { get; set; }
        public string? Fingerprint { get; set; }
    }
}
