// Records.cs - record model, flat JSON parser, formatting helpers and the per-record column values
// (Source, Destination, Protocol, Length, Info) shown in the record list.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

namespace TgcViewer
{
    /// <summary>One telemetry record. Only list columns are kept parsed; the raw JSON line is
    /// re-parsed on demand (details pane, filters on other fields) to keep memory per record small.</summary>
    sealed class Rec
    {
        public long No;                 // 1-based arrival number, stable even when old records are evicted
        public long Ts;                 // FILETIME (UTC)
        public string Type, Src, Proto;
        public uint Pid, Tid;
        public string Source, Dest, Info;
        public int Length;
        // The JSON line, kept as UTF-8: half the memory of a .NET string, decoded only when needed
        // (details pane, filters on non-column fields, export).
        byte[] raw;
        public string Raw
        {
            get => raw == null ? "" : Encoding.UTF8.GetString(raw);
            set => raw = value == null ? null : Encoding.UTF8.GetBytes(value);
        }
        public bool RawContains(string s) => Raw.IndexOf(s, StringComparison.OrdinalIgnoreCase) >= 0;
        public bool Alert, Failed, Marked;
        public int RegClass = -1;
        // display filter result, valid for FilterVersion
        public int FilterVersion = -1;
        public bool Pass;
        // coloring rule cache, valid for ColorVersion
        public int ColorVersion = -1;
        public short ColorIndex = -1;
    }

    /// <summary>pid -> image path, learned from the stream (thread-safe: parser writes, UI reads).</summary>
    sealed class ProcessNames
    {
        readonly ConcurrentDictionary<uint, string> images = new ConcurrentDictionary<uint, string>();
        public void Set(uint pid, string image) { if (!string.IsNullOrEmpty(image)) images[pid] = image; }
        public void SetIfMissing(uint pid, string image) { if (!string.IsNullOrEmpty(image)) images.TryAdd(pid, image); }
        public string Image(uint pid) { string s; return images.TryGetValue(pid, out s) ? s : null; }
        public string Name(uint pid)
        {
            if (pid == 4) return "System";
            if (pid == 0) return "Idle";
            string s;
            return images.TryGetValue(pid, out s) ? Fmt.BaseName(s) : "pid " + pid.ToString(CultureInfo.InvariantCulture);
        }
        public void Clear() => images.Clear();
        public int Count => images.Count;
    }

    /// <summary>Parser for the flat JSON objects TgcClient writes (one object per line).</summary>
    static class FlatJson
    {
        public static List<KeyValuePair<string, string>> Parse(string s)
        {
            var r = new List<KeyValuePair<string, string>>(24);
            int i = 0;
            Ws(s, ref i);
            if (i >= s.Length || s[i] != '{') throw new FormatException("not a JSON object");
            i++;
            for (;;)
            {
                Ws(s, ref i);
                if (i >= s.Length) throw new FormatException("unterminated object");
                if (s[i] == '}') break;
                if (s[i] == ',') { i++; continue; }
                string key = Str(s, ref i);
                Ws(s, ref i);
                if (i >= s.Length || s[i] != ':') throw new FormatException("expected ':'");
                i++;
                Ws(s, ref i);
                r.Add(new KeyValuePair<string, string>(key, Value(s, ref i)));
            }
            return r;
        }

        static void Ws(string s, ref int i) { while (i < s.Length && char.IsWhiteSpace(s[i])) i++; }

        static string Value(string s, ref int i)
        {
            if (i >= s.Length) throw new FormatException("missing value");
            char c = s[i];
            if (c == '"') return Str(s, ref i);
            if (c == '{' || c == '[')
            {
                int start = i, depth = 0;
                bool inStr = false;
                for (; i < s.Length; i++)
                {
                    char x = s[i];
                    if (inStr) { if (x == '\\') i++; else if (x == '"') inStr = false; continue; }
                    if (x == '"') inStr = true;
                    else if (x == '{' || x == '[') depth++;
                    else if ((x == '}' || x == ']') && --depth == 0) { i++; break; }
                }
                return s.Substring(start, i - start);
            }
            int b = i;
            while (i < s.Length && s[i] != ',' && s[i] != '}') i++;
            return s.Substring(b, i - b).Trim();
        }

        static string Str(string s, ref int i)
        {
            if (s[i] != '"') throw new FormatException("expected string");
            i++;
            var sb = new StringBuilder();
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) break;
                char e = s[i++];
                switch (e)
                {
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'u':
                        if (i + 4 <= s.Length) { sb.Append((char)Convert.ToInt32(s.Substring(i, 4), 16)); i += 4; }
                        break;
                    default: sb.Append(e); break;
                }
            }
            throw new FormatException("unterminated string");
        }
    }

    static class Fmt
    {
        public static readonly Dictionary<int, string> RegClass = new Dictionary<int, string>
        {
            { 0, "DeleteKey" }, { 1, "SetValue" }, { 2, "DeleteValue" }, { 3, "SetInformation" }, { 4, "RenameKey" },
            { 5, "EnumerateKey" }, { 6, "EnumerateValue" }, { 7, "QueryKey" }, { 8, "QueryValue" }, { 9, "QueryMultipleValues" },
            { 23, "QueryValue" }, { 27, "CreateKey" }, { 29, "OpenKey" }, { 30, "FlushKey" }, { 32, "LoadKey" },
            { 36, "QuerySecurity" }, { 38, "SetSecurity" }, { 41, "RestoreKey" }, { 43, "SaveKey" }, { 45, "ReplaceKey" },
        };
        public static bool IsRegistryRead(int cls) => cls == 5 || cls == 6 || cls == 7 || cls == 8 || cls == 9 || cls == 23 || cls == 29 || cls == 36;

        static readonly Dictionary<uint, string> NtStatus = new Dictionary<uint, string>
        {
            { 0x00000000, "STATUS_SUCCESS" }, { 0x00000103, "STATUS_PENDING" }, { 0x80000005, "STATUS_BUFFER_OVERFLOW" },
            { 0x80000006, "STATUS_NO_MORE_FILES" }, { 0x8000001A, "STATUS_NO_MORE_ENTRIES" }, { 0xC0000001, "STATUS_UNSUCCESSFUL" },
            { 0xC0000008, "STATUS_INVALID_HANDLE" }, { 0xC000000D, "STATUS_INVALID_PARAMETER" }, { 0xC000000F, "STATUS_NO_SUCH_FILE" },
            { 0xC0000011, "STATUS_END_OF_FILE" }, { 0xC0000022, "STATUS_ACCESS_DENIED" }, { 0xC0000023, "STATUS_BUFFER_TOO_SMALL" },
            { 0xC0000034, "STATUS_OBJECT_NAME_NOT_FOUND" }, { 0xC0000035, "STATUS_OBJECT_NAME_COLLISION" },
            { 0xC000003A, "STATUS_OBJECT_PATH_NOT_FOUND" }, { 0xC0000043, "STATUS_SHARING_VIOLATION" },
            { 0xC0000054, "STATUS_FILE_LOCK_CONFLICT" }, { 0xC0000056, "STATUS_DELETE_PENDING" }, { 0xC0000061, "STATUS_PRIVILEGE_NOT_HELD" },
            { 0xC0000101, "STATUS_DIRECTORY_NOT_EMPTY" }, { 0xC0000103, "STATUS_NOT_A_DIRECTORY" }, { 0xC00000BA, "STATUS_FILE_IS_A_DIRECTORY" },
            { 0xC00000BB, "STATUS_NOT_SUPPORTED" }, { 0xC0000121, "STATUS_CANNOT_DELETE" }, { 0xC0000135, "STATUS_DLL_NOT_FOUND" },
        };
        public static string StatusName(string hex)
        {
            uint v = HexValue(hex);
            string n;
            return NtStatus.TryGetValue(v, out n) ? n : (v >= 0xC0000000u ? "error" : v >= 0x80000000u ? "warning" : "success");
        }

        public static readonly string[] Disposition = { "SUPERSEDE", "OPEN", "CREATE", "OPEN_IF", "OVERWRITE", "OVERWRITE_IF" };
        public static readonly string[] CreateInfo = { "SUPERSEDED", "OPENED", "CREATED", "OVERWRITTEN", "EXISTS", "DOES_NOT_EXIST" };

        public static readonly KeyValuePair<uint, string>[] EventFlags =
        {
            new KeyValuePair<uint, string>(0x0001, "DATA_TRUNCATED"), new KeyValuePair<uint, string>(0x0002, "STRING_TRUNCATED"),
            new KeyValuePair<uint, string>(0x0004, "KERNEL_REQUESTOR"), new KeyValuePair<uint, string>(0x0008, "PAGING_IO"),
            new KeyValuePair<uint, string>(0x0010, "FAST_IO"), new KeyValuePair<uint, string>(0x0020, "PRE_OPERATION (status unknown)"),
            new KeyValuePair<uint, string>(0x0040, "DATA_UNAVAILABLE"), new KeyValuePair<uint, string>(0x0080, "TIER_METADATA (content off by policy)"),
            new KeyValuePair<uint, string>(0x0100, "SRC_ETW"), new KeyValuePair<uint, string>(0x0200, "SRC_INPROC"),
            new KeyValuePair<uint, string>(0x0400, "UNTRUSTED"), new KeyValuePair<uint, string>(0x0800, "RECONSTRUCTED (read back after the fact)"),
            new KeyValuePair<uint, string>(0x1000, "SRC_PACKET"), new KeyValuePair<uint, string>(0x2000, "SRC_EVENTLOG"),
            new KeyValuePair<uint, string>(0x8000, "FROM_SERVICE"),
        };

        static readonly KeyValuePair<uint, string>[] UsnReasonNames =
        {
            new KeyValuePair<uint, string>(0x100, "create"), new KeyValuePair<uint, string>(0x200, "delete"),
            new KeyValuePair<uint, string>(0x1, "overwrite"), new KeyValuePair<uint, string>(0x2, "extend"),
            new KeyValuePair<uint, string>(0x4, "truncate"), new KeyValuePair<uint, string>(0x1000, "rename-from"),
            new KeyValuePair<uint, string>(0x2000, "rename-to"), new KeyValuePair<uint, string>(0x10, "stream-overwrite"),
            new KeyValuePair<uint, string>(0x20, "stream-extend"), new KeyValuePair<uint, string>(0x40, "stream-truncate"),
            new KeyValuePair<uint, string>(0x200000, "stream-change"), new KeyValuePair<uint, string>(0x400, "ea"),
            new KeyValuePair<uint, string>(0x800, "security"), new KeyValuePair<uint, string>(0x8000, "basic-info"),
            new KeyValuePair<uint, string>(0x10000, "hardlink"), new KeyValuePair<uint, string>(0x100000, "reparse"),
            new KeyValuePair<uint, string>(0x4000, "indexable"), new KeyValuePair<uint, string>(0x40000, "object-id"),
        };

        public static string UsnReasons(uint r)
        {
            var parts = new List<string>();
            foreach (var kv in UsnReasonNames) if ((r & kv.Key) != 0) parts.Add(kv.Value);
            return (parts.Count == 0 ? "0x" + r.ToString("x") : string.Join("+", parts)) + ((r & 0x80000000u) != 0 ? " (close)" : "");
        }

        public static uint HexValue(string hex)
        {
            uint v = 0;
            if (!string.IsNullOrEmpty(hex) && hex.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                uint.TryParse(hex.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out v);
            return v;
        }

        /// <summary>Decimal or 0x-hex integer.</summary>
        public static bool TryNumber(string s, out long v)
        {
            v = 0;
            if (string.IsNullOrEmpty(s)) return false;
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                ulong u;
                if (!ulong.TryParse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out u)) return false;
                v = unchecked((long)u);
                return true;
            }
            return long.TryParse(s, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out v);
        }

        public static bool IsFailureStatus(string hex) => !string.IsNullOrEmpty(hex) && hex.StartsWith("0x", StringComparison.Ordinal) && HexValue(hex) >= 0xC0000000u;

        /// <summary>Time column / details text in the chosen format (FILETIME inputs).</summary>
        public static string Time(long ts, TimeFormat f, long firstTs, long prevTs)
        {
            if (ts <= 0 || ts > DateTime.MaxValue.ToFileTimeUtc()) return "";
            switch (f)
            {
                case TimeFormat.SinceStart: return ((ts - firstTs) / 1e7).ToString("0.000000", CultureInfo.InvariantCulture);
                case TimeFormat.SincePrevious: return (prevTs <= 0 ? 0 : (ts - prevTs) / 1e7).ToString("0.000000", CultureInfo.InvariantCulture);
                case TimeFormat.TimeOfDay: return DateTime.FromFileTimeUtc(ts).ToLocalTime().ToString("HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
                case TimeFormat.UtcDateTime: return DateTime.FromFileTimeUtc(ts).ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture) + " UTC";
                default: return DateTime.FromFileTimeUtc(ts).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture);
            }
        }

        public static string BaseName(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            int i = path.LastIndexOfAny(new[] { '\\', '/' });
            return i < 0 ? path : path.Substring(i + 1);
        }

        public static string Latin1(byte[] b)
        {
            var c = new char[b.Length];
            for (int i = 0; i < b.Length; i++) c[i] = (char)b[i];
            return new string(c);
        }

        public static string Printable(byte[] b, int max)
        {
            var sb = new StringBuilder();
            int n = Math.Min(b.Length, max);
            for (int i = 0; i < n; i++) sb.Append(b[i] >= 0x20 && b[i] < 0x7f ? (char)b[i] : '.');
            return sb.ToString();
        }

        // True when the bytes read as UTF-16LE text: even length and, in the sampled prefix, nearly
        // every high byte zero with printable low bytes (AMSI buffers, many file and registry payloads).
        public static bool LooksUtf16(byte[] b)
        {
            int n = Math.Min(b.Length, 400) & ~1;
            if (n < 4 || (b.Length & 1) != 0) return false;
            int text = 0;
            for (int i = 0; i < n; i += 2)
                if (b[i + 1] == 0 && (b[i] >= 0x20 && b[i] < 0x7f || b[i] == 9 || b[i] == 10 || b[i] == 13)) text++;
            return text * 10 >= (n / 2) * 9;
        }

        public static string PrintableUtf16(byte[] b, int maxChars)
        {
            var s = Encoding.Unicode.GetString(b, 0, Math.Min(b.Length, maxChars * 2) & ~1);
            var sb = new StringBuilder(s.Length);
            foreach (char c in s) sb.Append(c >= 0x20 && c != 0x7f ? c : '.');
            return sb.ToString();
        }

        public static string Hex(byte[] b, int max)
        {
            var sb = new StringBuilder();
            int n = Math.Min(b.Length, max);
            for (int i = 0; i < n; i++) sb.Append(b[i].ToString("x2")).Append(i + 1 < n ? " " : "");
            if (b.Length > max) sb.Append(" ...");
            return sb.ToString();
        }

        /// <summary>Registry value data rendered by REG_* type.</summary>
        public static string RegistryData(byte[] b, int type)
        {
            switch (type)
            {
                case 1: case 2: case 6: case 7:
                    return Encoding.Unicode.GetString(b, 0, b.Length & ~1).TrimEnd('\0').Replace('\0', '|');
                case 4: if (b.Length >= 4) return "0x" + BitConverter.ToUInt32(b, 0).ToString("x8") + " (" + BitConverter.ToUInt32(b, 0) + ")"; break;
                case 11: if (b.Length >= 8) return "0x" + BitConverter.ToUInt64(b, 0).ToString("x16"); break;
            }
            return Hex(b, 48);
        }

        public static readonly string[] RegTypes = { "REG_NONE", "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_DWORD", "REG_DWORD_BIG_ENDIAN",
                                                     "REG_LINK", "REG_MULTI_SZ", "REG_RESOURCE_LIST", "REG_FULL_RESOURCE_DESCRIPTOR",
                                                     "REG_RESOURCE_REQUIREMENTS_LIST", "REG_QWORD" };

        public static byte[] B64(string s)
        {
            if (string.IsNullOrEmpty(s)) return new byte[0];
            try { return Convert.FromBase64String(s); } catch (FormatException) { return new byte[0]; }
        }

        public static string DnsType(int t)
        {
            switch (t)
            {
                case 1: return "A"; case 28: return "AAAA"; case 5: return "CNAME"; case 12: return "PTR"; case 16: return "TXT";
                case 33: return "SRV"; case 15: return "MX"; case 65: return "HTTPS"; case 64: return "SVCB"; case 6: return "SOA"; case 2: return "NS";
            }
            return "type " + t;
        }

        // One entry of DNS-Client's QueryResults: an address ("::ffff:a.b.c.d" for v4-mapped) or
        // "type:  N data" for other records (5 = CNAME). Empty for a bare "::ffff:" remnant.
        public static string DnsAnswer(string a)
        {
            if (a.StartsWith("::ffff:", StringComparison.Ordinal)) return a.Substring(7);
            if (a.StartsWith("type:", StringComparison.Ordinal))
            {
                var rest = a.Substring(5).Trim();
                int sp = rest.IndexOf(' ');
                int t;
                if (sp > 0 && int.TryParse(rest.Substring(0, sp), out t)) return DnsType(t) + " " + rest.Substring(sp + 1).Trim();
            }
            return a;
        }

        public static string DnsStatus(long s)
        {
            switch (s)
            {
                case 9003: return "name does not exist (9003)";
                case 9501: return "no records (9501)";
                case 1460: return "timeout (1460)";
                case 9002: return "server failure (9002)";
                case 9005: return "refused (9005)";
                // Seen live on the A half of Windows' parallel A/AAAA lookup whose AAAA half returned
                // the addresses (v4-mapped): not a failed lookup.
                case 87: return "no answer for this record type (87)";
            }
            return "error " + s;
        }

        /// <summary>Readable PROCESS_*/THREAD_* access rights (the ones attackers use).</summary>
        public static string ProcessAccess(uint a, bool thread)
        {
            if (!thread && (a & 0x1FFFFF) == 0x1FFFFF) return "PROCESS_ALL_ACCESS";
            if (thread && (a & 0x1FFFFF) == 0x1FFFFF) return "THREAD_ALL_ACCESS";
            var parts = new List<string>();
            KeyValuePair<uint, string>[] map = thread
                ? new[] { new KeyValuePair<uint, string>(0x1, "TERMINATE"), new KeyValuePair<uint, string>(0x2, "SUSPEND_RESUME"),
                          new KeyValuePair<uint, string>(0x8, "GET_CONTEXT"), new KeyValuePair<uint, string>(0x10, "SET_CONTEXT"),
                          new KeyValuePair<uint, string>(0x20, "SET_INFORMATION"), new KeyValuePair<uint, string>(0x40, "QUERY_INFORMATION"),
                          new KeyValuePair<uint, string>(0x200, "DIRECT_IMPERSONATION"), new KeyValuePair<uint, string>(0x800, "QUERY_LIMITED") }
                : new[] { new KeyValuePair<uint, string>(0x1, "TERMINATE"), new KeyValuePair<uint, string>(0x2, "CREATE_THREAD"),
                          new KeyValuePair<uint, string>(0x8, "VM_OPERATION"), new KeyValuePair<uint, string>(0x10, "VM_READ"),
                          new KeyValuePair<uint, string>(0x20, "VM_WRITE"), new KeyValuePair<uint, string>(0x40, "DUP_HANDLE"),
                          new KeyValuePair<uint, string>(0x80, "CREATE_PROCESS"), new KeyValuePair<uint, string>(0x200, "SET_INFORMATION"),
                          new KeyValuePair<uint, string>(0x400, "QUERY_INFORMATION"), new KeyValuePair<uint, string>(0x800, "SUSPEND_RESUME"),
                          new KeyValuePair<uint, string>(0x1000, "QUERY_LIMITED") };
            foreach (var kv in map) if ((a & kv.Key) != 0) parts.Add(kv.Value);
            if ((a & 0x100000) != 0) parts.Add("SYNCHRONIZE");
            return parts.Count == 0 ? "0x" + a.ToString("x") : string.Join("|", parts);
        }

        /// <summary>Application protocol guess for a payload, like Wireshark's Protocol column.</summary>
        public static string L7(int ipProto, int lport, int rport, byte[] d)
        {
            bool p(int port) => lport == port || rport == port;
            if (p(53) || p(5353) || p(5355)) return p(5353) ? "MDNS" : p(5355) ? "LLMNR" : "DNS";
            if (p(137)) return "NBNS";
            if (p(138)) return "NBDS";
            if (p(1900)) return "SSDP";
            if (p(67) || p(68)) return "DHCP";
            if (ipProto == 17 && p(443)) return "QUIC";
            if (d.Length >= 5 && d[0] >= 20 && d[0] <= 23 && d[1] == 3 && d[2] <= 4) return "TLS";
            if (d.Length >= 4 && StartsWithAscii(d, "GET ", "POST", "PUT ", "HEAD", "DELE", "OPTI", "PATC", "HTTP")) return "HTTP";
            return ipProto == 17 ? "UDP" : "TCP";
        }

        static bool StartsWithAscii(byte[] d, params string[] prefixes)
        {
            foreach (var pf in prefixes)
            {
                bool ok = d.Length >= pf.Length;
                for (int i = 0; ok && i < pf.Length; i++) ok = d[i] == pf[i];
                if (ok) return true;
            }
            return false;
        }
    }

    /// <summary>Shares identical strings (paths, endpoints, type names repeat constantly).
    /// Single-threaded: used only by the parser thread.</summary>
    sealed class StringPool
    {
        readonly Dictionary<string, string> pool = new Dictionary<string, string>(StringComparer.Ordinal);
        public string Get(string s)
        {
            if (s == null) return null;
            string p;
            if (pool.TryGetValue(s, out p)) return p;
            if (pool.Count > 400000) pool.Clear();       // bound memory on very diverse data
            pool[s] = s;
            return s;
        }
    }

    /// <summary>Turns JSON lines into Rec objects. Runs on the parser thread.</summary>
    sealed class RecordFactory
    {
        public readonly ProcessNames Names;
        public int ParseErrors;
        long next;
        readonly StringPool pool = new StringPool();

        public RecordFactory(ProcessNames names) { Names = names; }
        public void Reset() { next = 0; ParseErrors = 0; }

        public Rec FromLine(string line)
        {
            List<KeyValuePair<string, string>> kv;
            try { kv = FlatJson.Parse(line); }
            catch (FormatException) { ParseErrors++; return null; }
            var d = new Dictionary<string, string>(kv.Count, StringComparer.Ordinal);
            foreach (var p in kv) d[p.Key] = p.Value;

            var r = new Rec { Raw = line, No = ++next };
            r.Type = Get(d, "type");
            r.Src = Get(d, "src");
            long.TryParse(Get(d, "ts"), NumberStyles.Integer, CultureInfo.InvariantCulture, out r.Ts);
            uint.TryParse(Get(d, "pid"), NumberStyles.Integer, CultureInfo.InvariantCulture, out r.Pid);
            uint.TryParse(Get(d, "tid"), NumberStyles.Integer, CultureInfo.InvariantCulture, out r.Tid);
            r.Failed = Fmt.IsFailureStatus(Get(d, "status"));
            r.Alert = IsAlert(r.Type, d);

            switch (r.Type)
            {
                case "process_create": case "snap_process": Names.Set(r.Pid, Get(d, "image")); break;
                case "image_load":
                    if (Get(d, "path").EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) Names.SetIfMissing(r.Pid, Get(d, "path"));
                    break;
                case "net_connection":
                    if (Get(d, "app").EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) Names.SetIfMissing(r.Pid, Get(d, "app"));
                    break;
            }
            Columns(r, d);
            r.Type = pool.Get(r.Type);
            r.Src = pool.Get(r.Src);
            r.Proto = pool.Get(r.Proto);
            r.Source = pool.Get(r.Source);
            r.Dest = pool.Get(r.Dest);
            if (next % 512 == 1) RecFields.NoteKeys(d.Keys);       // field names for validation and completion
            return r;
        }

        static string Get(Dictionary<string, string> d, string k) { string v; return d.TryGetValue(k, out v) ? v : ""; }
        static int Int(Dictionary<string, string> d, string k) { long v; return Fmt.TryNumber(Get(d, k), out v) ? (int)Math.Min(v, int.MaxValue) : 0; }

        static bool IsAlert(string type, Dictionary<string, string> d)
        {
            switch (type)
            {
                case "process_create": return Get(d, "ppid_spoofed") == "1";
                case "thread_create": return Get(d, "remote") == "1";
                case "snap_memregion": return Get(d, "unbacked_exec") == "1";
                case "usn": return Get(d, "gap") == "1";
                case "sensor_stats":
                    return (Get(d, "etw_session_running") == "0" && Get(d, "mode") == "usermode")
                        || (Get(d, "etw_events_lost") != "" && Get(d, "etw_events_lost") != "0")
                        || (Get(d, "etw_session_restarts") != "" && Get(d, "etw_session_restarts") != "0");
            }
            return false;
        }

        static string Ep(Dictionary<string, string> d, string addr, string port)
        {
            string a = Get(d, addr);
            return (a.Contains(":") ? "[" + a + "]" : a) + ":" + Get(d, port);
        }

        static void Endpoints(Rec r, Dictionary<string, string> d)
        {
            string local = Ep(d, "laddr", "lport"), remote = Ep(d, "raddr", "rport");
            if (Get(d, "dir") == "in") { r.Source = remote; r.Dest = local; }
            else { r.Source = local; r.Dest = remote; }
        }

        void Columns(Rec r, Dictionary<string, string> d)
        {
            string path = Get(d, "path");
            switch (r.Type)
            {
                case "process_create":
                    r.Proto = "PROC"; r.Dest = Fmt.BaseName(Get(d, "image"));
                    r.Info = "Start " + Fmt.BaseName(Get(d, "image")) + " (pid " + r.Pid + ")  " + Get(d, "cmdline")
                        + (Get(d, "ppid_spoofed") == "1" ? "  [PARENT SPOOFED: real creator pid " + Get(d, "creator_pid") + "]" : "");
                {
                    uint creator;
                    uint.TryParse(Get(d, "creator_pid"), NumberStyles.Integer, CultureInfo.InvariantCulture, out creator);   // never throw on a bad line
                    r.Source = Names.Name(creator) + " (" + creator.ToString(CultureInfo.InvariantCulture) + ")";
                }
                    break;
                case "process_exit":
                    r.Proto = "PROC"; r.Dest = Names.Name(r.Pid);
                    r.Info = "Exit, status " + Get(d, "exit_status");
                    break;
                case "thread_create": case "thread_exit":
                    r.Proto = "THREAD"; r.Dest = "tid " + r.Tid;
                    r.Info = (r.Type == "thread_create" ? "Thread start " : "Thread exit ") + Get(d, "start")
                        + (Get(d, "remote") == "1" ? "  [REMOTE THREAD from pid " + Get(d, "creator_pid") + "]" : "")
                        + (Get(d, "initial") == "1" ? "  (initial)" : "");
                    break;
                case "image_load":
                    r.Proto = "IMAGE"; r.Dest = path;
                    r.Info = "Load " + Fmt.BaseName(path) + "  @" + Get(d, "base") + (Get(d, "kernel") == "1" ? "  [kernel]" : "");
                    break;
                case "file_create":
                {
                    r.Proto = "FILE"; r.Dest = path;
                    int disp = Int(d, "disposition"), info = Int(d, "info");
                    r.Info = "Create " + Fmt.BaseName(path) + "  " + (disp < 6 ? Fmt.Disposition[disp] : "disp " + disp)
                        + (Get(d, "status") == "0x0" ? " -> " + (info < 6 ? Fmt.CreateInfo[info] : info.ToString()) : "  " + Fmt.StatusName(Get(d, "status")));
                    break;
                }
                case "file_read": case "file_write":
                    r.Proto = "FILE"; r.Dest = path; r.Length = Int(d, "xfer_len");
                    r.Info = (r.Type == "file_read" ? "Read " : "Write ") + Fmt.BaseName(path) + "  offset " + Get(d, "offset") + ", "
                        + Get(d, "xfer_len") + "/" + Get(d, "req_len") + " bytes" + (Get(d, "status") == "0x0" ? "" : "  " + Fmt.StatusName(Get(d, "status")));
                    break;
                case "file_setinfo":
                    r.Proto = "FILE"; r.Dest = path;
                    r.Info = "SetInfo " + Fmt.BaseName(path) + "  class " + Get(d, "class") + (Get(d, "status") == "0x0" ? "" : "  " + Fmt.StatusName(Get(d, "status")));
                    break;
                case "file_close":
                    r.Proto = "FILE"; r.Dest = path;
                    r.Info = "Close " + Fmt.BaseName(path) + "  read " + Get(d, "bytes_read") + " B, wrote " + Get(d, "bytes_written") + " B"
                        + (Get(d, "delete_pending") == "1" ? "  DELETED" : "");
                    break;
                case "registry":
                {
                    r.Proto = "REG";
                    r.RegClass = Int(d, "class");
                    string op;
                    if (!Fmt.RegClass.TryGetValue(r.RegClass, out op)) op = "class " + r.RegClass;
                    string key = Get(d, "key"), value = Get(d, "value");
                    r.Dest = value.Length > 0 ? key + "\\" + value : key;
                    // data_len is only meaningful for SetValue and for data actually returned
                    r.Length = Get(d, "data_b64").Length > 0 ? Fmt.B64(Get(d, "data_b64")).Length : r.RegClass == 1 ? Int(d, "data_len") : 0;
                    string s = op + " " + (value.Length > 0 ? Fmt.BaseName(key) + "\\" + value : Fmt.BaseName(key));
                    string data = Get(d, "data_b64");
                    if (data.Length > 0 && (r.RegClass == 1 || r.RegClass == 23 || r.RegClass == 8))
                        s += " = " + Fmt.RegistryData(Fmt.B64(data), Int(d, "value_type"));
                    else if (r.RegClass == 1 && (Fmt.HexValue(Get(d, "flags")) & 0x40) != 0) s += " = [data unavailable]";
                    r.Info = s + (Get(d, "status") == "0x0" ? "" : "  " + Fmt.StatusName(Get(d, "status")));
                    break;
                }
                case "net_connection":
                    Endpoints(r, d); r.Proto = Get(d, "proto") == "17" ? "UDP" : "TCP";
                    r.Info = char.ToUpperInvariant(Get(d, "kind").Length > 0 ? Get(d, "kind")[0] : ' ') + (Get(d, "kind").Length > 1 ? Get(d, "kind").Substring(1) : "")
                        + (Get(d, "rhost").Length > 0 ? "  " + Get(d, "rhost") : "")
                        + "  " + Fmt.BaseName(Get(d, "app")) + "  flow " + Get(d, "flow_id");
                    break;
                case "net_data":
                    Endpoints(r, d); r.Proto = Get(d, "proto") == "17" ? "UDP" : "TCP"; r.Length = Int(d, "indicated");
                    r.Info = (Get(d, "direction") == "recv" ? "Recv " : "Send ") + Get(d, "indicated") + " bytes" + (Get(d, "flow_id") != "0" ? "  flow " + Get(d, "flow_id") : "");
                    break;
                case "net_flow_end":
                    Endpoints(r, d); r.Proto = Get(d, "proto") == "17" ? "UDP" : "TCP";
                    r.Info = "Closed  sent " + Get(d, "bytes_sent") + " B, received " + Get(d, "bytes_recv") + " B  flow " + Get(d, "flow_id");
                    break;
                case "content":
                {
                    string method = Get(d, "method"), result = Get(d, "result");
                    byte[] data = Fmt.B64(Get(d, "data_b64"));
                    r.Length = data.Length;
                    string tail = result == "ok" ? "" : "  [" + result + "]";
                    if (method.StartsWith("packet", StringComparison.Ordinal))
                    {
                        Endpoints(r, d);
                        r.Proto = Fmt.L7(Int(d, "proto"), Int(d, "lport"), Int(d, "rport"), data);
                        r.Info = (method == "packet_in" ? "In " : "Out ") + Get(d, "op_len") + " bytes  \"" + Fmt.Printable(data, 60) + "\""
                            + (Get(d, "object_key") != "0" ? "  flow " + Get(d, "object_key") : "") + tail;
                    }
                    else
                    {
                        r.Proto = "CONTENT"; r.Dest = path;
                        string what = data.Length > 0 ? data.Length + " bytes \"" + Fmt.Printable(data, 50) + "\""
                                    : Get(d, "sha256").Length > 0 ? "sha256 " + Get(d, "sha256").Substring(0, 16) + "..." : "no data";
                        string label = method == "read_reread" ? "Read content" : method == "write_at_close" ? "Written content" : method == "file_hash" ? "File hash" : method;
                        r.Info = label + " " + Fmt.BaseName(path) + (method == "file_hash" ? "  " + Get(d, "op_len") + " B file" : "  @" + Get(d, "offset")) + "  " + what + tail;
                    }
                    break;
                }
                case "usn":
                    r.Proto = "USN"; r.Dest = Get(d, "name"); r.Source = "NTFS journal";
                    r.Info = Get(d, "gap") == "1" ? "JOURNAL GAP on " + Get(d, "volume") + ": file changes were lost"
                           : Fmt.UsnReasons(Fmt.HexValue(Get(d, "reason"))) + "  " + Get(d, "name") + (Get(d, "resumed") == "1" ? "  (first after resume)" : "");
                    break;
                case "image_analysis":
                    r.Proto = "PE"; r.Dest = path;
                    r.Info = Fmt.BaseName(path) + "  signature " + Get(d, "signature") + " " + Get(d, "signer") + "  imports " + Get(d, "imports")
                        + "  suspicious " + CountLines(Get(d, "suspicious_apis")) + "  sha256 " + (Get(d, "sha256").Length >= 16 ? Get(d, "sha256").Substring(0, 16) : "");
                    break;
                case "policy_decision":
                    r.Proto = "POLICY"; r.Dest = Names.Name(r.Pid);
                    r.Info = "Tier " + Get(d, "tier") + ": " + Get(d, "reason");
                    break;
                case "coverage":
                    r.Proto = "COVERAGE"; r.Dest = Names.Name(r.Pid);
                    r.Info = "kernel ETW " + Get(d, "kernel_etw") + ", file content " + Get(d, "file_content") + ", net content " + Get(d, "net_content")
                        + ", memscan " + Get(d, "memscan") + ", inject " + Get(d, "inject_state") + (Get(d, "existing") == "1" ? "  (pre-existing)" : "");
                    break;
                case "snap_process": r.Proto = "SNAP"; r.Dest = Fmt.BaseName(Get(d, "image")); r.Info = "Process " + Fmt.BaseName(Get(d, "image")) + "  " + Get(d, "cmdline"); break;
                case "snap_module": r.Proto = "SNAP"; r.Dest = path; r.Info = "Module " + path; break;
                case "snap_handle": r.Proto = "SNAP"; r.Dest = Get(d, "name"); r.Info = "Handle " + Get(d, "object_type") + "  " + Get(d, "name"); break;
                case "snap_socket": Endpoints(r, d); r.Proto = "SNAP"; r.Info = "Socket " + (Get(d, "proto") == "17" ? "UDP" : "TCP") + " state " + Get(d, "state"); break;
                case "snap_memregion":
                    r.Proto = "SNAP"; r.Dest = Get(d, "base");
                    r.Info = "Memory " + Get(d, "base") + " " + Get(d, "protect") + " " + Get(d, "mem_type") + (Get(d, "unbacked_exec") == "1" ? "  UNBACKED EXECUTABLE" : "") + "  " + Get(d, "mapped");
                    break;
                case "etw":
                    r.Proto = "ETW"; r.Dest = Get(d, "provider"); r.Length = Fmt.B64(Get(d, "payload_b64")).Length;
                    r.Info = Get(d, "provider") + "  event " + Get(d, "event_id") + "  opcode " + Get(d, "opcode");
                    break;
                case "sensor_stats":
                    r.Proto = "SENSOR"; r.Dest = "sensor";
                    r.Info = Get(d, "mode") + "  events " + Get(d, "etw_events") + ", lost " + Get(d, "etw_events_lost") + ", records " + Get(d, "etw_records")
                        + ", packets " + Get(d, "packet_frames") + ", pipe clients " + Get(d, "pipe_clients");
                    break;
                case "handle_op":
                {
                    r.Proto = "HANDLE";
                    uint target;
                    uint.TryParse(Get(d, "target_pid"), NumberStyles.Integer, CultureInfo.InvariantCulture, out target);
                    // The sensor sends the target's image (newer builds); the name table is the
                    // fallback, and may not know the target yet early in a capture.
                    string targetName = Get(d, "target_image").Length > 0 ? Fmt.BaseName(Get(d, "target_image")) : Names.Name(target);
                    r.Dest = targetName + " (" + target.ToString(CultureInfo.InvariantCulture) + ")";
                    string api = Get(d, "api").Length > 0 ? Get(d, "api") : Get(d, "op") + " " + Get(d, "object");
                    uint access = Fmt.HexValue(Get(d, "access"));
                    r.Info = api + " -> " + r.Dest + (Get(d, "target_tid") != "0" && Get(d, "target_tid") != "" ? " tid " + Get(d, "target_tid") : "")
                        + (access != 0 ? "  access " + Get(d, "access") + " (" + Fmt.ProcessAccess(access, Get(d, "object") == "thread") + ")" : "")
                        + (Get(d, "status") != "" && Get(d, "status") != "0x0" ? "  " + Fmt.StatusName(Get(d, "status")) : "");
                    // credential theft signature: another process reading lsass memory
                    if (targetName.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase) && (access & 0x0010) != 0 && Get(d, "object") == "process")
                    {
                        r.Alert = true;
                        r.Info += "  [READS LSASS MEMORY]";
                    }
                    break;
                }
                case "script":
                {
                    bool amsi = Get(d, "engine") == "amsi";
                    r.Proto = amsi ? "AMSI" : "PS";
                    string text = Get(d, "text");
                    r.Length = text.Length;
                    string oneLine = text.Replace("\r", " ").Replace("\n", " ").Replace("\t", " ");
                    if (oneLine.Length > 160) oneLine = oneLine.Substring(0, 160) + "...";
                    if (amsi)
                    {
                        r.Dest = Get(d, "name").Length > 0 ? Get(d, "name") : Get(d, "app");
                        long res;
                        Fmt.TryNumber(Get(d, "scan_result"), out res);
                        r.Info = "AMSI scan by " + Get(d, "app") + (res >= 32768 ? "  [DETECTED, result " + res + "]" : "") + "  " + oneLine;
                        if (res >= 32768) r.Alert = true;
                    }
                    else
                    {
                        r.Dest = Get(d, "path").Length > 0 ? Get(d, "path") : "(interactive / in-memory)";
                        r.Info = "Script block " + Get(d, "part") + "/" + Get(d, "parts") + "  " + oneLine;
                    }
                    break;
                }
                case "dns":
                {
                    r.Proto = "DNS"; r.Dest = Get(d, "name");
                    long qt, st;
                    Fmt.TryNumber(Get(d, "query_type"), out qt);
                    Fmt.TryNumber(Get(d, "status"), out st);
                    string answers = string.Join(", ", Get(d, "results").Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries)
                                                    .Select(a => Fmt.DnsAnswer(a.Trim())).Where(a => a.Length > 0));
                    bool routine = st == 9003 || st == 9501 || st == 87;           // NXDOMAIN, no records, no answer of this type
                    r.Info = "Lookup " + Fmt.DnsType((int)qt) + " " + Get(d, "name")
                           + (st == 0 ? " -> " + answers : (routine ? "  " : "  failed: ") + Fmt.DnsStatus(st));
                    if (st != 0 && !routine) r.Failed = true;
                    break;
                }
                case "task":
                    r.Proto = "TASK"; r.Dest = Get(d, "task");
                    r.Info = "Task " + Get(d, "action") + "  " + Get(d, "task") + (Get(d, "user").Length > 0 ? "  user " + Get(d, "user") : "")
                        + (Get(d, "action") == "launched" ? "  -> " + Get(d, "path") + " (pid " + Get(d, "task_pid") + ")" : "");
                    break;
                case "aggregate":
                {
                    r.Proto = "AGG";
                    // A summary of repeats: the first occurrence was sent in full and already counts
                    // as a failure if it was one. Use "agg && status != 0" to find failing repeats.
                    r.Failed = false;
                    string rt = Get(d, "record_type"), key = Get(d, "key"), value = Get(d, "value");
                    int op;
                    int.TryParse(Get(d, "operation"), out op);
                    string what = rt == "registry" ? (Fmt.RegClass.TryGetValue(op, out string nm) ? nm : "class " + op) + " " + key + (value.Length > 0 ? "\\" + value : "")
                                : rt == "handle_op" ? (op == 5 ? "OpenProcess" : op == 6 ? "OpenThread" : op == 2 ? "TerminateProcess" : op == 4 ? "SetThreadContext" : "api " + op)
                                                      + " -> " + Names.Name(uint.TryParse(Get(d, "target_pid"), out uint tp) ? tp : 0) + " (" + Get(d, "target_pid") + ") access " + Get(d, "access")
                                : rt == "dns" ? "Lookup " + Fmt.DnsType(op) + " " + key
                                : rt == "etw" ? Get(d, "provider") + " event " + op
                                : rt + " " + op;
                    r.Dest = rt == "registry" ? (value.Length > 0 ? key + "\\" + value : key) : rt == "dns" ? key : rt;
                    long first, last;
                    Fmt.TryNumber(Get(d, "first"), out first);
                    Fmt.TryNumber(Get(d, "last"), out last);
                    r.Info = "×" + Get(d, "count") + " more: " + what + (Get(d, "status") != "0x0" && Get(d, "status") != "" ? "  " + Fmt.StatusName(Get(d, "status")) : "")
                        + string.Format(CultureInfo.InvariantCulture, "  (over {0:0.0} s; the first one was sent in full)", Math.Max(0, last - first) / 1e7);
                    break;
                }
                default:
                    r.Proto = (r.Type ?? "?").ToUpperInvariant();
                    r.Info = r.Type;
                    break;
            }
        }

        static int CountLines(string s)
        {
            if (string.IsNullOrEmpty(s)) return 0;
            int n = 0;
            foreach (char c in s) if (c == '\n') n++;
            return s.EndsWith("\n", StringComparison.Ordinal) ? n : n + 1;
        }
    }
}
