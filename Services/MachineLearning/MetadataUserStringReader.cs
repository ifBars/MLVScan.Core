namespace MLVScan.Services.MachineLearning
{
    /// <summary>
    /// Enumerates the ECMA-335 <c>#US</c> (user string) heap directly from PE bytes.
    /// </summary>
    /// <remarks>
    /// Mono.Cecil does not expose heap enumeration. The walk deliberately mirrors the research
    /// pipeline's System.Reflection.Metadata loop, including how it advances past empty or padding
    /// entries, so string counts match <c>static-surface-v1</c>. Bytes are parsed as data only.
    /// </remarks>
    internal static class MetadataUserStringReader
    {
        private const int MaxHeapOffset = 0xFFFFFF;

        internal static bool TryReadUserStrings(byte[] image, out List<string> strings)
        {
            strings = new List<string>();
            if (!TryLocateUserStringHeap(image, out int heapStart, out int heapSize))
            {
                return false;
            }

            for (int offset = 1; offset < heapSize;)
            {
                if (offset > MaxHeapOffset)
                {
                    break;
                }

                string value = string.Empty;
                if (TryPeekCompressedInteger(image, heapStart, heapSize, offset, out int blobLength, out int headerSize))
                {
                    int start = offset + headerSize;
                    int byteCount = blobLength & ~1;
                    if (start + byteCount > heapSize)
                    {
                        break;
                    }

                    var characters = new char[byteCount / 2];
                    for (int index = 0; index < characters.Length; index++)
                    {
                        int position = heapStart + start + index * 2;
                        characters[index] = (char)(image[position] | (image[position + 1] << 8));
                    }

                    value = new string(characters);
                }

                strings.Add(value);
                int length = value.Length * 2 + 1;
                offset += length + (length < 128 ? 1 : length < 16384 ? 2 : 4);
            }

            return true;
        }

        private static bool TryPeekCompressedInteger(byte[] image, int heapStart, int heapSize, int offset,
            out int value, out int headerSize)
        {
            value = 0;
            headerSize = 0;
            if (offset >= heapSize)
            {
                return false;
            }

            byte first = image[heapStart + offset];
            if ((first & 0x80) == 0)
            {
                headerSize = 1;
                value = first;
                return true;
            }

            if ((first & 0xC0) == 0x80)
            {
                if (offset + 2 > heapSize)
                {
                    return false;
                }

                headerSize = 2;
                value = ((first & 0x3F) << 8) | image[heapStart + offset + 1];
                return true;
            }

            if ((first & 0xE0) == 0xC0)
            {
                if (offset + 4 > heapSize)
                {
                    return false;
                }

                headerSize = 4;
                value = ((first & 0x1F) << 24) | (image[heapStart + offset + 1] << 16) |
                        (image[heapStart + offset + 2] << 8) | image[heapStart + offset + 3];
                return true;
            }

            return false;
        }

        private static bool TryLocateUserStringHeap(byte[] image, out int heapStart, out int heapSize)
        {
            heapStart = 0;
            heapSize = 0;
            try
            {
                if (image.Length < 0x40 || image[0] != (byte)'M' || image[1] != (byte)'Z')
                {
                    return false;
                }

                int pe = ReadInt32(image, 0x3C);
                if (pe < 0 || pe + 24 > image.Length || ReadInt32(image, pe) != 0x00004550)
                {
                    return false;
                }

                int sectionCount = ReadUInt16(image, pe + 6);
                int optionalHeaderSize = ReadUInt16(image, pe + 20);
                int optionalHeader = pe + 24;
                int magic = ReadUInt16(image, optionalHeader);
                int directories = optionalHeader + (magic == 0x20B ? 112 : 96);
                int cliRva = ReadInt32(image, directories + 14 * 8);
                int sections = optionalHeader + optionalHeaderSize;
                if (cliRva == 0 || !TryRvaToOffset(image, sections, sectionCount, cliRva, out int cli))
                {
                    return false;
                }

                int metadataRva = ReadInt32(image, cli + 8);
                if (!TryRvaToOffset(image, sections, sectionCount, metadataRva, out int root) ||
                    ReadInt32(image, root) != 0x424A5342)
                {
                    return false;
                }

                int versionLength = ReadInt32(image, root + 12);
                int position = root + 16 + versionLength;
                int streamCount = ReadUInt16(image, position + 2);
                position += 4;
                for (int stream = 0; stream < streamCount; stream++)
                {
                    int streamOffset = ReadInt32(image, position);
                    int streamSize = ReadInt32(image, position + 4);
                    int nameStart = position + 8;
                    int nameEnd = Array.IndexOf(image, (byte)0, nameStart);
                    if (nameEnd < 0)
                    {
                        return false;
                    }

                    string name = System.Text.Encoding.ASCII.GetString(image, nameStart, nameEnd - nameStart);
                    position = nameStart + ((nameEnd - nameStart + 4) & ~3);
                    if (name == "#US")
                    {
                        heapStart = root + streamOffset;
                        heapSize = Math.Min(streamSize, image.Length - heapStart);
                        return heapStart > 0 && heapSize > 0;
                    }
                }
            }
            catch (IndexOutOfRangeException)
            {
            }
            catch (ArgumentException)
            {
            }

            return false;
        }

        private static bool TryRvaToOffset(byte[] image, int sections, int count, int rva, out int offset)
        {
            offset = 0;
            for (int index = 0; index < count; index++)
            {
                int header = sections + index * 40;
                int virtualSize = ReadInt32(image, header + 8);
                int virtualAddress = ReadInt32(image, header + 12);
                int rawSize = ReadInt32(image, header + 16);
                int rawPointer = ReadInt32(image, header + 20);
                if (rva >= virtualAddress && rva < virtualAddress + Math.Max(virtualSize, rawSize))
                {
                    offset = rva - virtualAddress + rawPointer;
                    return offset >= 0 && offset < image.Length;
                }
            }

            return false;
        }

        private static int ReadInt32(byte[] image, int offset) => BitConverter.ToInt32(image, offset);

        private static int ReadUInt16(byte[] image, int offset) => BitConverter.ToUInt16(image, offset);
    }
}
