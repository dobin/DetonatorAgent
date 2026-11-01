namespace DetonatorAgent.Services;

public static class FileWriter {
    /// Writes a byte array to a file, optionally XOR decoding it byte by byte during the write process
    public static FileWriteResult Write(string filePath, byte[] content, byte? xorKey = null) {
        try {
            if (content == null || content.Length == 0) {
                return new FileWriteResult(FileWriteStatus.Failed, "Content to write cannot be null or empty.");
            }

            using (var fileStream = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize: 4096, useAsync: false)) {
                if (xorKey.HasValue) {
                    // Write with XOR decoding, one byte at a time
                    // With this we make sure MDE doesnt find any (unencrypted) maldware artefacts in memory
                    byte[] singleByte = new byte[1];
                    for (int i = 0; i < content.Length; i++) {
                        singleByte[0] = (byte)(content[i] ^ xorKey.Value);
                        fileStream.Write(singleByte, 0, 1);
                    }
                }
                else {
                    // No XOR decoding needed, write directly
                    fileStream.Write(content, 0, content.Length);
                }
            }

            // The controller observes this target before launch. Disappearance
            // or modification alone is not proof that antivirus was responsible.
            return new FileWriteResult(FileWriteStatus.Written) {
                FilePath = filePath,
                ExpectedLength = content.Length,
                DetectionPaths = new[] { filePath }
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) {
            var code = AntivirusDetection.GetNativeErrorCode(ex);
            return new FileWriteResult(code.HasValue ? FileWriteStatus.Detected : FileWriteStatus.Failed, ex.Message) {
                FilePath = filePath,
                ExpectedLength = content.Length,
                NativeErrorCode = code,
                DetectionEvidence = code.HasValue ? "windows_error" : null,
                DetectionPaths = new[] { filePath }
            };
        }
    }
}
