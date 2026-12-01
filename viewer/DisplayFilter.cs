// DisplayFilter.cs - Wireshark-style display filter language.
//
//   expr       := or
//   or         := and   { ("||" | "or")  and }
//   and        := not   { ("&&" | "and") not }
//   not        := ("!" | "not") not | primary
//   primary    := "(" expr ")" | field [ op value ]
//   op         := == eq | != ne | > gt | < lt | >= ge | <= le | contains | matches | ~
//   value      := number (decimal or 0x hex) | "quoted string" | bare word
//
// A bare name without an operator is a test:
//   protocol name   dns tls http quic tcp udp reg file proc ...   (the Protocol column)
//   record type     registry, file_write, net_connection ...      (or a prefix: file, net, snap)
//   flag            alert, failed, marked
//   field           true when the record has that field and it is not empty/0
//
// Comparisons are numeric when both sides are numbers, otherwise case-insensitive text.
// "contains" is case-insensitive; "matches" is a case-insensitive .NET regular expression.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace TgcViewer
{
    sealed class FilterException : Exception
    {
        public readonly int Position;
        public FilterException(string message, int position) : base(message) { Position = position; }
    }

    abstract class FilterNode
    {
        public abstract bool Eval(RecFields f);
    }

    /// <summary>A compiled display filter. Empty text compiles to "match everything".</summary>
    sealed class DisplayFilter
    {
        public readonly string Text;
        readonly FilterNode root;
        public bool IsEmpty => root == null;

        DisplayFilter(string text, FilterNode root) { Text = text; this.root = root; }

        public static readonly DisplayFilter All = new DisplayFilter("", null);

        public static DisplayFilter Compile(string text)
        {
            text = (text ?? "").Trim();
            if (text.Length == 0) return All;
            var p = new Parser(text);
            var node = p.ParseExpr();
            p.ExpectEnd();
            return new DisplayFilter(text, node);
        }

        public static bool TryCompile(string text, out DisplayFilter f, out string error)
        {
            try { f = Compile(text); error = null; return true; }
            catch (FilterException ex) { f = null; error = ex.Message; return false; }
        }

        public bool Match(RecFields f) => root == null || root.Eval(f);

        /// <summary>Quotes a value for use in a filter expression.</summary>
        public static string Quote(string v)
        {
            if (v == null) return "\"\"";
            long n;
            if (Fmt.TryNumber(v, out n)) return v;
            return "\"" + v.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";
        }

        // ------------------------------------------------------------------- parser
        enum Tok { End, Ident, Number, String, LParen, RParen, And, Or, Not, Op }

        sealed class Parser
        {
            readonly string s;
            int i;
            Tok tok;
            string val;
            int tokPos;

            public Parser(string s) { this.s = s; Next(); }

            void Next()
            {
                while (i < s.Length && char.IsWhiteSpace(s[i])) i++;
                tokPos = i;
                if (i >= s.Length) { tok = Tok.End; val = null; return; }
                char c = s[i];
                if (c == '(') { i++; tok = Tok.LParen; return; }
                if (c == ')') { i++; tok = Tok.RParen; return; }
                if (c == '&' && Peek(1) == '&') { i += 2; tok = Tok.And; return; }
                if (c == '|' && Peek(1) == '|') { i += 2; tok = Tok.Or; return; }
                if (c == '!' && Peek(1) == '=') { i += 2; tok = Tok.Op; val = "!="; return; }
                if (c == '!') { i++; tok = Tok.Not; return; }
                if (c == '=' && Peek(1) == '=') { i += 2; tok = Tok.Op; val = "=="; return; }
                if ((c == '>' || c == '<') && Peek(1) == '=') { i += 2; tok = Tok.Op; val = c + "="; return; }
                if (c == '>' || c == '<') { i++; tok = Tok.Op; val = c.ToString(); return; }
                if (c == '~') { i++; tok = Tok.Op; val = "matches"; return; }
                if (c == '"')
                {
                    var sb = new StringBuilder();
                    i++;
                    while (i < s.Length && s[i] != '"')
                    {
                        if (s[i] == '\\' && i + 1 < s.Length) { i++; }
                        sb.Append(s[i++]);
                    }
                    if (i >= s.Length) throw new FilterException("Missing closing quote", tokPos);
                    i++;
                    tok = Tok.String; val = sb.ToString(); return;
                }
                // bare word: identifiers, numbers, addresses, paths without spaces
                int b = i;
                while (i < s.Length && !char.IsWhiteSpace(s[i]) && "()&|!=<>~\"".IndexOf(s[i]) < 0) i++;
                if (i == b) throw new FilterException("Unexpected character '" + c + "'", b);
                val = s.Substring(b, i - b);
                string lower = val.ToLowerInvariant();
                switch (lower)
                {
                    case "and": tok = Tok.And; return;
                    case "or": tok = Tok.Or; return;
                    case "not": tok = Tok.Not; return;
                    case "eq": tok = Tok.Op; val = "=="; return;
                    case "ne": tok = Tok.Op; val = "!="; return;
                    case "gt": tok = Tok.Op; val = ">"; return;
                    case "lt": tok = Tok.Op; val = "<"; return;
                    case "ge": tok = Tok.Op; val = ">="; return;
                    case "le": tok = Tok.Op; val = "<="; return;
                    case "contains": tok = Tok.Op; val = "contains"; return;
                    case "matches": tok = Tok.Op; val = "matches"; return;
                }
                long n;
                tok = Fmt.TryNumber(val, out n) ? Tok.Number : Tok.Ident;
            }

            char Peek(int k) => i + k < s.Length ? s[i + k] : '\0';

            public void ExpectEnd()
            {
                if (tok != Tok.End) throw new FilterException("Unexpected \"" + Describe() + "\"", tokPos);
            }

            string Describe() => tok == Tok.End ? "end of filter" : val ?? tok.ToString();

            public FilterNode ParseExpr()
            {
                var left = ParseAnd();
                while (tok == Tok.Or) { Next(); left = new OrNode(left, ParseAnd()); }
                return left;
            }

            FilterNode ParseAnd()
            {
                var left = ParseNot();
                while (tok == Tok.And) { Next(); left = new AndNode(left, ParseNot()); }
                return left;
            }

            FilterNode ParseNot()
            {
                if (tok == Tok.Not) { Next(); return new NotNode(ParseNot()); }
                return ParsePrimary();
            }

            FilterNode ParsePrimary()
            {
                if (tok == Tok.LParen)
                {
                    Next();
                    var e = ParseExpr();
                    if (tok != Tok.RParen) throw new FilterException("Missing \")\"", tokPos);
                    Next();
                    return e;
                }
                if (tok != Tok.Ident) throw new FilterException(tok == Tok.End ? "Filter is incomplete" : "Expected a field name, found \"" + Describe() + "\"", tokPos);
                string field = val.ToLowerInvariant();
                int fieldPos = tokPos;
                Next();
                if (tok != Tok.Op)
                {
                    if (!RecFields.IsKnownTest(field)) throw new FilterException("\"" + field + "\" is neither a protocol, a record type nor a field", fieldPos);
                    return new TestNode(field);
                }
                string op = val;
                int opPos = tokPos;
                Next();
                if (tok != Tok.Ident && tok != Tok.Number && tok != Tok.String)
                    throw new FilterException("Expected a value after \"" + op + "\"", opPos);
                string value = val;
                Next();
                if (op == "matches")
                {
                    try { return new MatchesNode(field, new Regex(value, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)); }
                    catch (ArgumentException ex) { throw new FilterException("Invalid regular expression: " + ex.Message, opPos); }
                }
                if (!RecFields.IsKnownField(field)) throw new FilterException("Unknown field \"" + field + "\" (see Help > Display Filter Reference)", fieldPos);
                return new CompareNode(field, op, value);
            }
        }

        // ------------------------------------------------------------------- nodes
        sealed class OrNode : FilterNode
        {
            readonly FilterNode a, b;
            public OrNode(FilterNode a, FilterNode b) { this.a = a; this.b = b; }
            public override bool Eval(RecFields f) => a.Eval(f) || b.Eval(f);
        }
        sealed class AndNode : FilterNode
        {
            readonly FilterNode a, b;
            public AndNode(FilterNode a, FilterNode b) { this.a = a; this.b = b; }
            public override bool Eval(RecFields f) => a.Eval(f) && b.Eval(f);
        }
        sealed class NotNode : FilterNode
        {
            readonly FilterNode a;
            public NotNode(FilterNode a) { this.a = a; }
            public override bool Eval(RecFields f) => !a.Eval(f);
        }

        sealed class TestNode : FilterNode
        {
            readonly string name;
            // A protocol or record-type name means only that: "task" must not also match raw ETW
            // records through their numeric "task" field (write "task != 0" for that).
            readonly bool kindOnly;
            public TestNode(string name)
            {
                this.name = name;
                kindOnly = Array.IndexOf(RecFields.Protocols, name) >= 0 || Array.IndexOf(RecFields.Types, name) >= 0;
            }
            public override bool Eval(RecFields f)
            {
                var r = f.Rec;
                switch (name)
                {
                    case "alert": return r.Alert;
                    case "failed": case "failure": return r.Failed;
                    case "marked": return r.Marked;
                }
                if (r.Proto != null && string.Equals(r.Proto, name, StringComparison.OrdinalIgnoreCase)) return true;
                if (r.Type != null && (r.Type == name || (r.Type.StartsWith(name, StringComparison.Ordinal) && r.Type.Length > name.Length && r.Type[name.Length] == '_')))
                    return true;
                if (kindOnly) return false;
                string v = f.Get(name);
                return !string.IsNullOrEmpty(v) && v != "0";
            }
        }

        sealed class CompareNode : FilterNode
        {
            readonly string field, op, value;
            readonly long num;
            readonly bool isNum;
            public CompareNode(string field, string op, string value)
            {
                this.field = field; this.op = op; this.value = value;
                isNum = Fmt.TryNumber(value, out num);
            }
            public override bool Eval(RecFields f)
            {
                string v = f.Get(field);
                if (v == null) return op == "!=";                // absent field: only "!=" holds
                if (op == "contains") return v.IndexOf(value, StringComparison.OrdinalIgnoreCase) >= 0;
                long n;
                int cmp;
                if (isNum && Fmt.TryNumber(v, out n)) cmp = n.CompareTo(num);
                else cmp = string.Compare(v, value, StringComparison.OrdinalIgnoreCase);
                switch (op)
                {
                    case "==": return cmp == 0;
                    case "!=": return cmp != 0;
                    case ">": return cmp > 0;
                    case "<": return cmp < 0;
                    case ">=": return cmp >= 0;
                    case "<=": return cmp <= 0;
                }
                return false;
            }
        }

        sealed class MatchesNode : FilterNode
        {
            readonly string field;
            readonly Regex re;
            public MatchesNode(string field, Regex re) { this.field = field; this.re = re; }
            public override bool Eval(RecFields f)
            {
                string v = f.Get(field);
                return v != null && re.IsMatch(v);
            }
        }
    }

    /// <summary>Field access for filter evaluation. Header fields come from the Rec; anything
    /// else parses the record's JSON once per record (reuse one instance per thread).</summary>
    sealed class RecFields
    {
        public Rec Rec { get; private set; }
        readonly ProcessNames names;
        Dictionary<string, string> parsed;
        string dataText;

        public RecFields(ProcessNames names) { this.names = names; }

        public RecFields For(Rec r) { Rec = r; parsed = null; dataText = null; return this; }

        // fields every record has, plus synthetic ones; JSON keys of any record type are added at runtime
        static readonly HashSet<string> Known = new HashSet<string>(StringComparer.Ordinal)
        {
            "no", "type", "src", "pid", "tid", "ts", "seq", "flags", "proc", "process", "protocol", "source", "destination",
            "length", "info", "data", "alert", "failed", "marked",
            // every field TgcClient writes, so filters (and coloring rules) compile before any data arrives
            "ppid", "creator_pid", "creator_tid", "ppid_spoofed", "session", "create_time", "logon_id", "integrity", "image", "cmdline",
            "user_sid", "exit_status", "start", "remote", "initial", "base", "size", "sig_level", "sig_type", "kernel", "path",
            "target_pid", "target_tid", "object", "op", "access", "file_key", "major", "share", "options", "disposition", "attrs",
            "status", "dev_type", "offset", "req_len", "xfer_len", "irp_flags", "class", "target", "bytes_read", "bytes_written",
            "reads", "writes", "fo_flags", "delete_pending", "sync_type", "protect", "value_type", "data_len", "key", "value",
            "kind", "flow_id", "app", "stream_offset", "direction", "indicated", "bytes_sent", "bytes_recv", "established",
            "proto", "dir", "laddr", "lport", "raddr", "rport", "sha256", "imphash", "signature", "signer", "signer_flags",
            "machine", "sections", "rwx_sections", "imports", "max_entropy", "pe_flags", "compile_ts", "suspicious_apis",
            "all_imports", "tier", "reason", "threads", "elevated", "wow64", "handle", "type_index", "file_type", "object_type",
            "name", "state", "alloc_base", "alloc_protect", "mem_type", "unbacked_exec", "mapped", "provider", "event_id",
            "version", "opcode", "level", "task", "keyword", "mode", "etw_events", "etw_events_lost", "etw_records",
            "start_key", "kernel_etw", "file_content", "net_content", "inproc", "memscan", "inject_state", "existing", "notes",
            "method", "result", "ref_seq", "object_key", "op_len", "last_write", "usn", "file_ref", "parent_ref", "source_info",
            "gap", "resumed", "volume", "info",
            // decoded ETW and aggregation
            "api", "engine", "part", "parts", "script_id", "text", "scan_result", "detected", "content_size", "original_size",
            "filtered", "query_type", "results", "options", "action", "task", "user", "task_pid", "record_type", "operation",
            "count", "first", "last", "window_start", "rhost", "target_image",
        };
        public static readonly SortedSet<string> SeenKeys = new SortedSet<string>(StringComparer.Ordinal);
        static readonly object seenLock = new object();

        public static void NoteKeys(IEnumerable<string> keys)
        {
            lock (seenLock) foreach (var k in keys) if (SeenKeys.Count < 1000) SeenKeys.Add(k);
        }

        public static bool IsKnownField(string name)
        {
            if (Known.Contains(name)) return true;
            lock (seenLock) return SeenKeys.Contains(name);
        }

        // Protocol column labels and record types (and their prefixes) usable as bare tests.
        public static readonly string[] Protocols =
        {
            "dns", "mdns", "llmnr", "nbns", "nbds", "ssdp", "dhcp", "tls", "http", "quic", "tcp", "udp", "proc", "thread", "image", "file", "content", "reg", "usn",
            "etw", "sensor", "snap", "pe", "policy", "coverage", "handle", "ps", "amsi", "task", "agg",
        };
        public static readonly string[] Types =
        {
            "process_create", "process_exit", "thread_create", "thread_exit", "image_load", "handle_op", "file_create",
            "file_read", "file_write", "file_setinfo", "file_close", "file_section", "registry", "net_connection", "net_data",
            "net_flow_end", "image_analysis", "policy_decision", "snap_process", "snap_module", "snap_handle", "snap_socket",
            "snap_memregion", "etw", "sensor_stats", "coverage", "content", "usn", "script", "dns", "task", "aggregate",
            "process", "net", "snap", "policy", "sensor",                         // prefixes
        };

        public static bool IsKnownTest(string name)
        {
            if (name == "alert" || name == "failed" || name == "failure" || name == "marked") return true;
            if (Array.IndexOf(Protocols, name) >= 0 || Array.IndexOf(Types, name) >= 0) return true;
            return IsKnownField(name);
        }

        public static IEnumerable<string> AllFieldNames()
        {
            var all = new SortedSet<string>(Known, StringComparer.Ordinal);
            lock (seenLock) all.UnionWith(SeenKeys);
            all.Remove("data_b64");
            return all;
        }

        public string Get(string name)
        {
            var r = Rec;
            switch (name)
            {
                case "no": return r.No.ToString(CultureInfo.InvariantCulture);
                case "type": return r.Type;
                case "src": return r.Src;
                case "pid": return r.Pid.ToString(CultureInfo.InvariantCulture);
                case "tid": return r.Tid.ToString(CultureInfo.InvariantCulture);
                case "ts": return r.Ts.ToString(CultureInfo.InvariantCulture);
                case "proc": case "process": return names.Name(r.Pid);
                case "protocol": return r.Proto;
                case "source": return r.Source ?? names.Name(r.Pid);
                case "destination": return r.Dest;
                case "length": return r.Length.ToString(CultureInfo.InvariantCulture);
                case "info": return r.Info;
                case "alert": return r.Alert ? "1" : "0";
                case "failed": return r.Failed ? "1" : "0";
                case "marked": return r.Marked ? "1" : "0";
                case "data":
                    if (dataText == null)
                    {
                        string b64 = Field("data_b64") ?? Field("payload_b64");   // ETW records carry payload_b64
                        dataText = "";
                        if (!string.IsNullOrEmpty(b64))
                        {
                            try { dataText = Fmt.Latin1(Convert.FromBase64String(b64)); } catch (FormatException) { }
                        }
                    }
                    return dataText.Length > 0 ? dataText : null;
            }
            return Field(name);
        }

        string Field(string name)
        {
            if (parsed == null)
            {
                parsed = new Dictionary<string, string>(StringComparer.Ordinal);
                try { foreach (var p in FlatJson.Parse(Rec.Raw)) parsed[p.Key] = p.Value; } catch (FormatException) { }
            }
            string v;
            return parsed.TryGetValue(name, out v) ? v : null;
        }
    }
}
