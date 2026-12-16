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

    /// <summary>
    /// Stable account id (PUUID / <c>sub</c>) from the live session file, if readable.
    /// Survives refresh-token rotation; unlike hashing the refresh token itself.
    /// </summary>
    internal static string? LiveAccountId()
    {
        var path = Items[0].ResolveLivePath();
        if (path is null || !File.Exists(path))
            return null;
        try
        {
            return AccountIdFromSettings(File.ReadAllText(path));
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

        // Require a stable account id so later switches can tell this account apart after
        // refresh-token rotation (hashing the refresh token itself is not safe).
        var accountId = LiveAccountId();
        if (accountId is null)
            throw new InvalidOperationException(
                "Could not read a stable account id from the Riot session file. " +
                "Sign in with \"Stay signed in\", close the client normally, then save again.");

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
                AccountId = accountId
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

            // Only wipe auth-related live paths. Shared install/metadata paths often need
            // elevation and must not abort restoring the Stay signed in session.
            ClearLiveAuthSession();

            var restoredRequired = false;
            foreach (var item in Items)
            {
                var live = item.ResolveLivePath();
                if (live is null)
                    continue;

                try
                {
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
                        if (item.Required)
                            restoredRequired = true;
                    }
                    else
                    {
                        var source = Path.Combine(snapshotDir, item.SnapshotName);
                        if (!Directory.Exists(source))
                            continue;
                        DecryptCopyDirectory(source, live, item.IgnoredNames);
                    }
                }
                catch (Exception ex) when (!item.Required)
                {
                    Trace.WriteLine($"Optional restore skipped for {item.SnapshotName}: {ex.Message}");
                }
            }

            if (!restoredRequired)
                throw new InvalidOperationException(
                    $"Could not restore the required {profile.DisplayName()} session file.");

            var mapping = LoadMapping();
            mapping.CurrentProfile = profile.Id();
            if (mapping.Profiles.TryGetValue(profile.Id(), out var meta))
                meta.AccountId = LiveAccountId() ?? meta.AccountId;
            SaveMapping(mapping);
            Trace.WriteLine($"Restored {profile.Id()} session from snapshot.");
        }
        catch
        {
            try
            {
                ClearLiveAuthSession();
                foreach (var item in Items)
                {
                    var backup = Path.Combine(rollback, item.SnapshotName);
                    var live = item.ResolveLivePath();
                    if (live is null || !PathExists(backup))
                        continue;
                    try
                    {
                        CopyPathRaw(backup, live, item.IgnoredNames);
                    }
                    catch (Exception copyEx)
                    {
                        Trace.WriteLine($"Rollback copy failed for {item.SnapshotName}: {copyEx.Message}");
                        if (item.Required)
                            throw;
                    }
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
    /// Never deletes Deceive's saved snapshots under <see cref="AccountsRoot"/>.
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

            // Refuse to touch anything under Deceive's own accounts folder.
            if (IsUnderAccountsRoot(live))
            {
                Trace.WriteLine($"Refusing to clear path under accounts root: {live}");
                continue;
            }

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

        // Only clear the "which profile is live" marker. Saved profile snapshots stay intact.
        var mapping = LoadMapping();
        var kept = string.Join(", ", mapping.Profiles.Keys);
        mapping.CurrentProfile = null;
        SaveMapping(mapping);
        Trace.WriteLine($"Cleared live Riot session for sign-in. Saved profiles kept: [{kept}]");
    }

    private static bool IsUnderAccountsRoot(string path)
    {
        try
        {
            var full = Path.GetFullPath(path);
            var root = Path.GetFullPath(AccountsRoot)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            return full.StartsWith(root, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Remove live Riot auth session files needed before restoring a snapshot.
    /// Does not touch install Config / ProgramData metadata (permission failures there
    /// previously aborted restore and left the user on the sign-in screen despite a good save).
    /// </summary>
    internal static void ClearLiveAuthSession()
    {
        foreach (var item in Items)
        {
            if (item.SnapshotName is "InstallConfig" or "RiotMetadata")
                continue;

            var live = item.ResolveLivePath();
            if (live is null || !PathExists(live))
                continue;
            if (IsUnderAccountsRoot(live))
                continue;

            try
            {
                DeletePath(live);
            }
            catch (Exception ex)
            {
                if (item.Required)
                    throw;
                Trace.WriteLine($"Optional clear skipped for {item.SnapshotName}: {ex.Message}");
            }
        }
    }

    internal static void ClearLiveSession()
    {
        foreach (var item in Items)
        {
            var live = item.ResolveLivePath();
            if (live is null)
                continue;
            try
            {
                DeletePath(live);
            }
            catch (Exception ex)
            {
                if (item.Required)
                    throw;
                Trace.WriteLine($"Optional clear skipped for {item.SnapshotName}: {ex.Message}");
            }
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

    /// <summary>
    /// True when the live session's stable account id matches the id stored for this profile.
    /// Uses PUUID / <c>sub</c>, not the refresh token (which Riot rotates during a session).
    /// </summary>
    internal static bool LiveMatchesProfile(RiotAccountProfile profile)
    {
        var mapping = LoadMapping();
        if (!mapping.Profiles.TryGetValue(profile.Id(), out var meta) || string.IsNullOrEmpty(meta.AccountId))
            return false;
        var live = LiveAccountId();
        return live is not null && string.Equals(live, meta.AccountId, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Which saved profile owns the live account, by stable account id. Null if unknown or unmatched.
    /// </summary>
    internal static RiotAccountProfile? FindProfileMatchingLive()
    {
        var live = LiveAccountId();
        if (live is null)
            return null;

        var mapping = LoadMapping();
        foreach (var profile in new[] { RiotAccountProfile.Valorant, RiotAccountProfile.LeagueTft })
        {
            if (mapping.Profiles.TryGetValue(profile.Id(), out var meta) &&
                !string.IsNullOrEmpty(meta.AccountId) &&
                string.Equals(live, meta.AccountId, StringComparison.OrdinalIgnoreCase))
                return profile;
        }
        return null;
    }

    /// <summary>
    /// Stable Riot account identifier from session YAML: the <c>sub</c> cookie (PUUID),
    /// or the <c>sub</c> claim inside <c>id_token</c> when the cookie form is absent.
    /// </summary>
    internal static string? AccountIdFromSettings(string contents)
    {
        var fromCookie = ExtractSubCookieValue(contents);
        if (fromCookie is not null)
            return fromCookie;

        var idToken = ExtractYamlValue(contents, "id_token");
        if (string.IsNullOrWhiteSpace(idToken) || idToken is "''" or "\"\"" or "~" or "null")
            return null;
        return AccountIdFromJwt(idToken.Trim().Trim('"', '\''));
    }

    /// <summary>
    /// Cookie-list form used by Riot Client. Entries often look like:
    /// <c>- domain: ...</c> / <c>name: sub</c> / <c>value: &lt;uuid&gt;</c>
    /// (field order varies; <c>name</c> is not always on the dash line).
    /// </summary>
    private static string? ExtractSubCookieValue(string contents)
    {
        // name: sub then a nearby value: <uuid>
        var nameThenValue = Regex.Match(
            contents,
            @"name:\s*[""']?sub[""']?\s*\n(?:[^\n]*\n){0,8}?\s*value:\s*[""']?([0-9a-fA-F-]{36})[""']?",
            RegexOptions.IgnoreCase | RegexOptions.Multiline);
        if (nameThenValue.Success)
            return NormalizeAccountId(nameThenValue.Groups[1].Value);

        // value: <uuid> then a nearby name: sub
        var valueThenName = Regex.Match(
            contents,
            @"value:\s*[""']?([0-9a-fA-F-]{36})[""']?\s*\n(?:[^\n]*\n){0,8}?\s*name:\s*[""']?sub[""']?",
            RegexOptions.IgnoreCase | RegexOptions.Multiline);
        if (valueThenName.Success)
            return NormalizeAccountId(valueThenName.Groups[1].Value);

        // Flat key form (less common).
        var flat = ExtractYamlValue(contents, "sub");
        return NormalizeAccountId(flat);
    }

    private static string? AccountIdFromJwt(string jwt)
    {
        try
        {
            var parts = jwt.Split('.');
            if (parts.Length < 2)
                return null;
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            switch (payload.Length % 4)
            {
                case 2: payload += "=="; break;
                case 3: payload += "="; break;
            }
            var json = Encoding.UTF8.GetString(Convert.FromBase64String(payload));
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("sub", out var sub))
                return NormalizeAccountId(sub.GetString());
        }
        catch (Exception ex)
        {
            Trace.WriteLine($"Could not parse id_token for account id: {ex.Message}");
        }
        return null;
    }

    private static string? NormalizeAccountId(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return null;
        var value = raw.Trim().Trim('"', '\'');
        if (value.Length is < 32 or > 64)
            return null;
        // PUUID is typically 36 chars with hyphens; accept hyphenless hex too.
        if (!Regex.IsMatch(value, @"^[0-9a-fA-F-]{32,64}$"))
            return null;
        return value.ToLowerInvariant();
    }

    internal static bool SettingsHaveRefreshToken(string contents)
    {
        var token = ExtractYamlValue(contents, "refresh_token");
        if (!string.IsNullOrWhiteSpace(token) && token is not ("''" or "\"\"" or "~" or "null"))
            return true;
        // Older Stay signed in layouts persist an ssid cookie instead of a PSL refresh_token.
        return ExtractSsidCookiePresent(contents);
    }

    private static bool ExtractSsidCookiePresent(string contents)
    {
        var match = Regex.Match(
            contents,
            @"name:\s*[""']?ssid[""']?\s*\n(?:[^\n]*\n){0,8}?\s*value:\s*[""']?(\S+)[""']?",
            RegexOptions.IgnoreCase | RegexOptions.Multiline);
        if (!match.Success)
            return false;
        var value = match.Groups[1].Value.Trim().Trim('"', '\'');
        return !string.IsNullOrEmpty(value) && value is not ("~" or "null");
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

        /// <summary>
        /// Stable Riot account id (PUUID from the <c>sub</c> cookie / token claim).
        /// Must not be derived from refresh_token — that value rotates during a session.
        /// </summary>
        public string? AccountId { get; set; }
    }
}
