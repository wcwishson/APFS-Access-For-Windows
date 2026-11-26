using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ApfsAccess.Bootstrap;

internal sealed record PayloadManifestEntry(
    string RelativePath,
    long Length,
    string Sha256);

internal sealed record PayloadManifest(
    int SchemaVersion,
    string Format,
    string Algorithm,
    int FileCount,
    IReadOnlyList<PayloadManifestEntry> Files,
    IReadOnlyDictionary<string, PayloadManifestEntry> FilesByRelativePath)
{
    internal const string ManifestFileName = ".payload-manifest.json";
    internal const string MarkerFileName = ".payload.sha256";
    internal const int SupportedSchemaVersion = 1;
    internal const string ExpectedFormat = "apfs-access-payload-manifest";
    internal const string ExpectedAlgorithm = "SHA256";
    internal const int MaxManifestBytes = 4 * 1024 * 1024;
    internal const int MaxManifestEntries = 10_000;
    internal const int MaxPayloadEntryCount = MaxManifestEntries * 2;
    internal const long MaxPayloadFileBytes = 512L * 1024 * 1024;

    private static readonly string[] ExcludedRootSegments =
    [
        ".apfsaccess-portable",
        "runtime",
        "logs",
        "temp",
        "pilot-feedback",
        "rw-journal",
    ];

    internal static PayloadManifest ReadFromPayloadZip(byte[] payloadBytes)
    {
        using var memory = new MemoryStream(payloadBytes, writable: false);
        using var archive = new ZipArchive(memory, ZipArchiveMode.Read, leaveOpen: false);
        return ReadFromZipArchive(archive);
    }

    internal static PayloadManifest ReadFromZipArchive(ZipArchive archive)
    {
        ZipArchiveEntry? manifestEntry = null;
        foreach (var entry in archive.Entries)
        {
            var normalized = entry.FullName.Replace('\\', '/').TrimStart('/');
            if (!string.Equals(normalized, ManifestFileName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (manifestEntry is not null)
            {
                throw new InvalidDataException(
                    $"Portable payload archive contains duplicate '{ManifestFileName}' entries.");
            }

            manifestEntry = entry;
        }

        if (manifestEntry is null)
        {
            throw new InvalidDataException(
                $"Portable payload manifest '{ManifestFileName}' is missing from the payload archive.");
        }

        if (manifestEntry.Length > MaxManifestBytes)
        {
            throw new InvalidDataException(
                $"Portable payload manifest '{ManifestFileName}' exceeds maximum allowed size.");
        }

        using var stream = manifestEntry.Open();
        var bytes = ReadBoundedBytes(stream, MaxManifestBytes, ManifestFileName);
        return Parse(bytes);
    }

    internal static PayloadManifest Parse(ReadOnlySpan<byte> utf8Json)
    {
        if (utf8Json.IsEmpty)
        {
            throw new InvalidDataException("Portable payload manifest is empty.");
        }

        if (utf8Json.Length > MaxManifestBytes)
        {
            throw new InvalidDataException("Portable payload manifest exceeds maximum allowed size.");
        }

        using var document = JsonDocument.Parse(
            utf8Json.ToArray(),
            new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 16,
            });

        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("Portable payload manifest root must be a JSON object.");
        }

        if (!root.TryGetProperty("schemaVersion", out var schemaVersionElement) ||
            schemaVersionElement.ValueKind != JsonValueKind.Number ||
            !schemaVersionElement.TryGetInt32(out var schemaVersion) ||
            schemaVersion != SupportedSchemaVersion)
        {
            throw new InvalidDataException("Portable payload manifest schemaVersion is missing or unsupported.");
        }

        if (!root.TryGetProperty("format", out var formatElement) ||
            formatElement.ValueKind != JsonValueKind.String ||
            !string.Equals(formatElement.GetString(), ExpectedFormat, StringComparison.Ordinal))
        {
            throw new InvalidDataException("Portable payload manifest format is invalid.");
        }

        if (!root.TryGetProperty("algorithm", out var algorithmElement) ||
            algorithmElement.ValueKind != JsonValueKind.String ||
            !string.Equals(algorithmElement.GetString(), ExpectedAlgorithm, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("Portable payload manifest algorithm is invalid.");
        }

        if (!root.TryGetProperty("files", out var filesElement) ||
            filesElement.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidDataException("Portable payload manifest files array is missing.");
        }

        var count = filesElement.GetArrayLength();
        if (count <= 0 || count > MaxManifestEntries)
        {
            throw new InvalidDataException("Portable payload manifest files count is out of bounds.");
        }

        if (!root.TryGetProperty("fileCount", out var fileCountElement) ||
            fileCountElement.ValueKind != JsonValueKind.Number ||
            !fileCountElement.TryGetInt32(out var fileCount) ||
            fileCount != count)
        {
            throw new InvalidDataException("Portable payload manifest fileCount does not match files array length.");
        }

        var entries = new List<PayloadManifestEntry>(count);
        var byPath = new Dictionary<string, PayloadManifestEntry>(count, StringComparer.OrdinalIgnoreCase);

        foreach (var item in filesElement.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException("Portable payload manifest entry must be a JSON object.");
            }

            if (!item.TryGetProperty("relativePath", out var pathElement) ||
                pathElement.ValueKind != JsonValueKind.String)
            {
                throw new InvalidDataException("Portable payload manifest entry is missing relativePath.");
            }

            var relativePath = ValidateAndNormalizeRelativePath(pathElement.GetString());

            if (!item.TryGetProperty("length", out var lengthElement) ||
                lengthElement.ValueKind != JsonValueKind.Number ||
                !lengthElement.TryGetInt64(out var length) ||
                length < 0)
            {
                throw new InvalidDataException(
                    $"Portable payload manifest entry '{relativePath}' has an invalid length.");
            }

            if (!item.TryGetProperty("sha256", out var shaElement) ||
                shaElement.ValueKind != JsonValueKind.String)
            {
                throw new InvalidDataException(
                    $"Portable payload manifest entry '{relativePath}' is missing sha256.");
            }

            var sha256 = ValidateAndNormalizeSha256(shaElement.GetString(), relativePath);
            var entry = new PayloadManifestEntry(relativePath, length, sha256);
            if (!byPath.TryAdd(relativePath, entry))
            {
                throw new InvalidDataException(
                    $"Portable payload manifest contains duplicate entry '{relativePath}'.");
            }

            entries.Add(entry);
        }

        return new PayloadManifest(
            schemaVersion,
            ExpectedFormat,
            ExpectedAlgorithm,
            fileCount,
            entries,
            byPath);
    }

    internal bool Matches(PayloadManifest other)
    {
        if (SchemaVersion != other.SchemaVersion ||
            !string.Equals(Format, other.Format, StringComparison.Ordinal) ||
            !string.Equals(Algorithm, other.Algorithm, StringComparison.OrdinalIgnoreCase) ||
            FileCount != other.FileCount ||
            Files.Count != other.Files.Count)
        {
            return false;
        }

        foreach (var expected in other.Files)
        {
            if (!FilesByRelativePath.TryGetValue(expected.RelativePath, out var actual) ||
                !string.Equals(actual.RelativePath, expected.RelativePath, StringComparison.OrdinalIgnoreCase) ||
                actual.Length != expected.Length ||
                !string.Equals(actual.Sha256, expected.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Validates every immutable payload component in <paramref name="directoryPath"/> against the declared and expected SHA-256 manifests.
    /// </summary>
    internal static bool TryValidateDirectory(
        string directoryPath,
        string expectedPayloadHash,
        PayloadManifest? expectedManifest,
        out string? failureReason)
    {
        failureReason = null;

        try
        {
            if (!Directory.Exists(directoryPath))
            {
                failureReason = "Payload directory does not exist.";
                return false;
            }

            if (IsReparsePoint(directoryPath))
            {
                failureReason = "Payload directory is a reparse point.";
                return false;
            }

            if (!TryReadValidatedMarker(directoryPath, expectedPayloadHash, out failureReason))
            {
                return false;
            }

            if (!TryReadValidatedDiskManifest(directoryPath, expectedManifest, out var diskManifest, out failureReason) ||
                diskManifest is null)
            {
                return false;
            }

            return TryVerifyDeclaredPayloadFiles(directoryPath, diskManifest, out failureReason);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            failureReason = $"Payload directory validation failed due to I/O or access error: {ex.Message}";
            return false;
        }
    }

    private static bool TryReadValidatedMarker(
        string directoryPath,
        string expectedPayloadHash,
        out string? failureReason)
    {
        var markerPath = Path.Combine(directoryPath, MarkerFileName);
        if (!File.Exists(markerPath) || IsReparsePoint(markerPath))
        {
            failureReason = "Payload marker file is missing or invalid.";
            return false;
        }

        var markerInfo = new FileInfo(markerPath);
        if (markerInfo.Length > 256)
        {
            failureReason = "Payload marker file exceeds expected size.";
            return false;
        }

        string markerText;
        using (var markerStream = OpenReadShared(markerPath))
        {
            using var reader = new StreamReader(markerStream, Encoding.UTF8);
            markerText = reader.ReadToEnd().Trim();
        }

        if (!string.Equals(markerText, expectedPayloadHash, StringComparison.OrdinalIgnoreCase))
        {
            failureReason = "Payload marker hash mismatch.";
            return false;
        }

        failureReason = null;
        return true;
    }

    private static bool TryReadValidatedDiskManifest(
        string directoryPath,
        PayloadManifest? expectedManifest,
        out PayloadManifest? diskManifest,
        out string? failureReason)
    {
        diskManifest = null;
        var manifestPath = Path.Combine(directoryPath, ManifestFileName);
        if (!File.Exists(manifestPath) || IsReparsePoint(manifestPath))
        {
            failureReason = $"Payload manifest '{ManifestFileName}' is missing.";
            return false;
        }

        var manifestInfo = new FileInfo(manifestPath);
        if (manifestInfo.Length > MaxManifestBytes)
        {
            failureReason = $"Payload manifest '{ManifestFileName}' exceeds maximum allowed size.";
            return false;
        }

        using var manifestStream = OpenReadShared(manifestPath);
        var manifestBytes = ReadBoundedBytes(manifestStream, MaxManifestBytes, ManifestFileName);
        diskManifest = Parse(manifestBytes);

        if (expectedManifest is not null && !diskManifest.Matches(expectedManifest))
        {
            failureReason = "On-disk payload manifest does not match embedded package manifest.";
            return false;
        }

        failureReason = null;
        return true;
    }

    private static bool TryVerifyDeclaredPayloadFiles(
        string directoryPath,
        PayloadManifest diskManifest,
        out string? failureReason)
    {
        var fullRoot = Path.GetFullPath(directoryPath);
        var fullRootWithSep = EnsureTrailingDirectorySeparator(fullRoot);
        var observedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var enumerationOptions = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            AttributesToSkip = 0,
            IgnoreInaccessible = false,
        };

        foreach (var fsEntry in Directory.EnumerateFileSystemEntries(fullRoot, "*", enumerationOptions))
        {
            if (IsReparsePoint(fsEntry))
            {
                failureReason = $"Payload entry '{fsEntry}' is a reparse point.";
                return false;
            }

            if (Directory.Exists(fsEntry))
            {
                continue;
            }

            var relative = Path.GetRelativePath(fullRoot, fsEntry).Replace('\\', '/');
            if (string.Equals(relative, MarkerFileName, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(relative, ManifestFileName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!diskManifest.FilesByRelativePath.ContainsKey(relative))
            {
                failureReason = $"Payload directory contains unexpected file '{relative}'.";
                return false;
            }

            observedFiles.Add(relative);
        }

        if (observedFiles.Count != diskManifest.Files.Count)
        {
            var missing = diskManifest.Files.FirstOrDefault(f => !observedFiles.Contains(f.RelativePath));
            failureReason = missing is not null
                ? $"Payload component '{missing.RelativePath}' is missing."
                : "Payload directory file count does not match manifest.";
            return false;
        }

        foreach (var entry in diskManifest.Files)
        {
            var filePath = Path.GetFullPath(
                Path.Combine(fullRoot, entry.RelativePath.Replace('/', Path.DirectorySeparatorChar)));
            if (!filePath.StartsWith(fullRootWithSep, StringComparison.OrdinalIgnoreCase))
            {
                failureReason = $"Payload component path '{entry.RelativePath}' escapes root directory.";
                return false;
            }

            var fileInfo = new FileInfo(filePath);
            if (!fileInfo.Exists || (fileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                failureReason = $"Payload component '{entry.RelativePath}' is missing or invalid.";
                return false;
            }

            if (fileInfo.Length != entry.Length)
            {
                failureReason = $"Payload component '{entry.RelativePath}' size mismatch (expected {entry.Length}, got {fileInfo.Length}).";
                return false;
            }

            string actualSha;
            using (var stream = OpenReadShared(filePath))
            {
                actualSha = Convert.ToHexString(SHA256.HashData(stream));
            }

            if (!string.Equals(actualSha, entry.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                failureReason = $"Payload component '{entry.RelativePath}' SHA-256 mismatch.";
                return false;
            }
        }

        failureReason = null;
        return true;
    }

    /// <summary>
    /// Extracts payload archive entries into <paramref name="stagingPath"/> with zip-slip, reparse-point, duplicate, and size bounds checks.
    /// </summary>
    internal static void ExtractZipSafely(ZipArchive archive, string stagingPath)
    {
        if (archive.Entries.Count > MaxPayloadEntryCount)
        {
            throw new InvalidDataException("Portable payload archive entry count exceeds maximum allowed limit.");
        }

        var fullStagingRoot = Path.GetFullPath(stagingPath);
        var fullStagingRootWithSep = EnsureTrailingDirectorySeparator(fullStagingRoot);
        var extractedFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in archive.Entries)
        {
            var rawName = entry.FullName;
            if (string.IsNullOrWhiteSpace(rawName) || rawName.IndexOf('\0') >= 0)
            {
                throw new InvalidDataException("Portable payload archive contains an invalid entry name.");
            }

            var isDirectory = rawName.EndsWith('/') || rawName.EndsWith('\\');
            var trimmedName = rawName.TrimEnd('/', '\\');
            if (string.IsNullOrEmpty(trimmedName))
            {
                continue;
            }

            var normalizedForPath = ValidateZipEntryRelativePath(trimmedName);
            var destinationPath = Path.GetFullPath(
                Path.Combine(fullStagingRoot, normalizedForPath.Replace('/', Path.DirectorySeparatorChar)));

            if (!destinationPath.StartsWith(fullStagingRootWithSep, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"Portable payload entry '{rawName}' escapes staging directory.");
            }

            if (isDirectory)
            {
                CreateDirectoryNoReparsePoints(fullStagingRoot, destinationPath);
                continue;
            }

            if (string.Equals(normalizedForPath, MarkerFileName, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(
                    $"Portable payload archive must not supply '{MarkerFileName}' directly.");
            }

            if (entry.Length > MaxPayloadFileBytes)
            {
                throw new InvalidDataException(
                    $"Portable payload entry '{normalizedForPath}' exceeds maximum allowed size.");
            }

            if (!extractedFiles.Add(normalizedForPath))
            {
                throw new InvalidDataException(
                    $"Portable payload archive contains duplicate entry '{normalizedForPath}'.");
            }

            var parentDir = Path.GetDirectoryName(destinationPath)!;
            CreateDirectoryNoReparsePoints(fullStagingRoot, parentDir);

            using var source = entry.Open();
            using var destination = new FileStream(
                destinationPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 64 * 1024);
            CopyStreamBounded(source, destination, MaxPayloadFileBytes, normalizedForPath);
        }
    }

    private static void CopyStreamBounded(Stream source, Stream destination, long maxBytes, string entryName)
    {
        var buffer = new byte[64 * 1024];
        long total = 0;
        while (true)
        {
            var read = source.Read(buffer, 0, buffer.Length);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > maxBytes)
            {
                throw new InvalidDataException(
                    $"Portable payload entry '{entryName}' exceeds maximum allowed decompressed size of {maxBytes} bytes.");
            }

            destination.Write(buffer, 0, read);
        }
    }

    internal static string ValidateAndNormalizeRelativePath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath) ||
            !string.Equals(rawPath, rawPath.Trim(), StringComparison.Ordinal))
        {
            throw new InvalidDataException("Portable payload manifest contains an empty or untrimmed path.");
        }

        if (rawPath.StartsWith('/') || rawPath.StartsWith('\\') ||
            rawPath.EndsWith('/') || rawPath.EndsWith('\\') ||
            rawPath.Contains('\\') || rawPath.Contains(':') ||
            Path.IsPathRooted(rawPath))
        {
            throw new InvalidDataException($"Portable payload manifest contains an invalid path '{rawPath}'.");
        }

        foreach (var ch in rawPath)
        {
            if (ch < 0x20)
            {
                throw new InvalidDataException($"Portable payload manifest contains control characters in '{rawPath}'.");
            }
        }

        var segments = rawPath.Split('/');
        foreach (var segment in segments)
        {
            if (string.IsNullOrEmpty(segment) ||
                segment == "." ||
                segment == ".." ||
                segment.Contains('\0'))
            {
                throw new InvalidDataException($"Portable payload manifest contains an invalid segment in '{rawPath}'.");
            }
        }

        if (string.Equals(rawPath, MarkerFileName, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(rawPath, ManifestFileName, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException($"Portable payload manifest must not include '{rawPath}'.");
        }

        if (ExcludedRootSegments.Any(excluded => string.Equals(segments[0], excluded, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidDataException($"Portable payload manifest must not include mutable path '{rawPath}'.");
        }

        return rawPath;
    }

    private static string ValidateZipEntryRelativePath(string rawEntry)
    {
        var normalized = rawEntry.Replace('\\', '/');
        if (normalized.StartsWith('/') || normalized.Contains(':') || Path.IsPathRooted(normalized))
        {
            throw new InvalidDataException($"Portable payload archive contains a rooted entry '{rawEntry}'.");
        }

        foreach (var ch in normalized)
        {
            if (ch < 0x20)
            {
                throw new InvalidDataException($"Portable payload archive contains invalid characters in '{rawEntry}'.");
            }
        }

        var segments = normalized.Split('/');
        foreach (var segment in segments)
        {
            if (string.IsNullOrEmpty(segment) || segment == "." || segment == "..")
            {
                throw new InvalidDataException($"Portable payload archive contains unsafe path '{rawEntry}'.");
            }
        }

        return normalized;
    }

    private static string ValidateAndNormalizeSha256(string? rawSha256, string relativePath)
    {
        if (string.IsNullOrWhiteSpace(rawSha256) || rawSha256.Length != 64)
        {
            throw new InvalidDataException(
                $"Portable payload manifest entry '{relativePath}' has an invalid SHA-256 digest.");
        }

        foreach (var ch in rawSha256)
        {
            if (!Uri.IsHexDigit(ch))
            {
                throw new InvalidDataException(
                    $"Portable payload manifest entry '{relativePath}' has a non-hex SHA-256 digest.");
            }
        }

        return rawSha256.ToUpperInvariant();
    }

    private static byte[] ReadBoundedBytes(Stream stream, int maxBytes, string name)
    {
        using var memory = new MemoryStream();
        var buffer = new byte[16 * 1024];
        var total = 0;
        while (true)
        {
            var read = stream.Read(buffer, 0, buffer.Length);
            if (read == 0)
            {
                break;
            }

            total += read;
            if (total > maxBytes)
            {
                throw new InvalidDataException(
                    $"Portable payload entry '{name}' exceeds maximum allowed size of {maxBytes} bytes.");
            }

            memory.Write(buffer, 0, read);
        }

        return memory.ToArray();
    }

    private static FileStream OpenReadShared(string path)
        => new(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 64 * 1024,
            FileOptions.SequentialScan);

    private static bool IsReparsePoint(string path)
        => (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;

    private static void CreateDirectoryNoReparsePoints(string rootPath, string targetDirectory)
    {
        var relative = Path.GetRelativePath(rootPath, targetDirectory);
        if (string.Equals(relative, ".", StringComparison.Ordinal))
        {
            if (IsReparsePoint(rootPath))
            {
                throw new IOException($"Staging directory '{rootPath}' is a reparse point.");
            }

            return;
        }

        var current = rootPath;
        foreach (var segment in relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
        {
            current = Path.Combine(current, segment);
            if (Directory.Exists(current))
            {
                if (IsReparsePoint(current))
                {
                    throw new IOException($"Directory '{current}' is a reparse point.");
                }
            }
            else if (File.Exists(current))
            {
                throw new IOException($"Path '{current}' conflicts with an existing file.");
            }
            else
            {
                Directory.CreateDirectory(current);
            }
        }
    }

    private static string EnsureTrailingDirectorySeparator(string path)
        => path.EndsWith(Path.DirectorySeparatorChar) || path.EndsWith(Path.AltDirectorySeparatorChar)
            ? path
            : path + Path.DirectorySeparatorChar;
}
