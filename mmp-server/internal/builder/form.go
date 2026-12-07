// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package builder

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"mmp/common/payload"
)

// Families are the OS families a task can name (Common 5.4, the schema's tOS), in the form's order.
var Families = []string{"windows", "ubuntu", "debian", "rhel", "rocky", "alma", "sles", "opensuse"}

// DefaultMinVersion is the form's suggestion for a family's oldest version ("" = any).
var DefaultMinVersion = map[string]string{"windows": "10.0.14393"}

// Parameter kinds of the form. Each writes a parameter spec (Common 5.4.1); the author never writes a pattern
// unless he picks KindPattern.
const (
	KindText      = "text"
	KindWinPath   = "winpath"
	KindLinuxPath = "linuxpath"
	KindNumber    = "number"
	KindChoice    = "choice"
	KindYesNo     = "yesno"
	KindPattern   = "pattern"
	KindList      = "list" // a string_list of an imported task: shown, kept as it is, not editable here
)

// The patterns the path kinds write. The executor matches a value against the whole pattern (anchored, R221).
// Neither allows a wildcard or a quote; the Windows one takes either slash.
const (
	WinPathPattern   = `[A-Za-z]:[\\/][A-Za-z0-9 _.()\\/-]*`
	LinuxPathPattern = `/[A-Za-z0-9 _.()/-]*`
)

// KindNames are the form's words for the kinds, in its order.
var KindNames = [][2]string{{KindText, "Text"}, {KindWinPath, "Windows path"}, {KindLinuxPath, "Linux path"}, {KindNumber, "Number"},
	{KindChoice, "One of a list"}, {KindYesNo, "Yes or no"}, {KindPattern, "Own pattern"}}

// MaxParams bounds the form (a task may have more; the builder isn't the place for it).
const MaxParams = 24

// ParamRow is one parameter as the form shows it.
type ParamRow struct {
	Name     string
	Kind     string
	Default  string
	MaxLen   string
	Min, Max string
	Choices  string // one per line
	Pattern  string
	Required bool
	Rule     string // what the spec says, in words, for the row's note
}

var paramName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Rows turns a task's parameter specs into form rows, by name.
func Rows(t *payload.Task) []ParamRow {
	names := make([]string, 0, len(t.Params))
	for n := range t.Params {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []ParamRow
	for _, n := range names {
		out = append(out, row(n, t.Params[n]))
	}
	return out
}

func row(name string, s payload.ParamSpec) ParamRow {
	r := ParamRow{Name: name, Required: s.Required != nil && *s.Required}
	itoa := func(p *int64) string {
		if p == nil {
			return ""
		}
		return strconv.FormatInt(*p, 10)
	}
	switch s.Type {
	case "bool":
		r.Kind = KindYesNo
		if b, ok := s.Default.(bool); ok {
			r.Default = map[bool]string{true: "yes", false: "no"}[b]
		}
		r.Rule = "yes or no"
	case "int":
		r.Kind, r.Min, r.Max = KindNumber, itoa(s.Min), itoa(s.Max)
		if s.Default != nil {
			r.Default = fmt.Sprint(s.Default)
		}
		r.Rule = "a whole number from " + r.Min + " to " + r.Max
	case "string_list":
		r.Kind = KindList
		r.Rule = "a list of texts (kept as imported; not editable in this form)"
	default:
		r.MaxLen = itoa(s.MaxLen)
		if d, ok := s.Default.(string); ok {
			r.Default = d
		}
		switch {
		case len(s.Enum) > 0:
			r.Kind, r.Choices = KindChoice, strings.Join(s.Enum, "\n")
			r.Rule = "one of: " + strings.Join(s.Enum, ", ")
		case s.Pattern == nil:
			r.Kind = KindText
			r.Rule = "any text up to " + r.MaxLen + " characters"
		case *s.Pattern == WinPathPattern:
			r.Kind, r.Pattern = KindWinPath, *s.Pattern
			r.Rule = "a Windows path: drive letter, either slash, no wildcards or quotes · pattern " + *s.Pattern
		case *s.Pattern == LinuxPathPattern:
			r.Kind, r.Pattern = KindLinuxPath, *s.Pattern
			r.Rule = "an absolute Linux path, no wildcards or quotes · pattern " + *s.Pattern
		default:
			r.Kind, r.Pattern = KindPattern, *s.Pattern
			r.Rule = "text that matches the whole pattern " + *s.Pattern
		}
	}
	return r
}

// spec turns a form row into a parameter spec. old is the spec the draft had under this name (for KindList).
func (r ParamRow) spec(old payload.ParamSpec, hasOld bool) (payload.ParamSpec, error) {
	var s payload.ParamSpec
	num := func(what, v string, def int64) (*int64, error) {
		v = strings.TrimSpace(v)
		if v == "" {
			return &def, nil
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s %q is not a whole number", what, v)
		}
		return &n, nil
	}
	if r.Required {
		t := true
		s.Required = &t
	}
	var err error
	switch r.Kind {
	case KindYesNo:
		s.Type = "bool"
		switch strings.ToLower(strings.TrimSpace(r.Default)) {
		case "":
		case "yes", "true":
			s.Default = true
		case "no", "false":
			s.Default = false
		default:
			return s, fmt.Errorf("the default of a yes-or-no parameter is yes, no or empty")
		}
	case KindNumber:
		s.Type = "int"
		if s.Min, err = num("the lowest value", r.Min, 0); err != nil {
			return s, err
		}
		if s.Max, err = num("the highest value", r.Max, 1000); err != nil {
			return s, err
		}
		if d := strings.TrimSpace(r.Default); d != "" {
			n, err := strconv.ParseInt(d, 10, 64)
			if err != nil {
				return s, fmt.Errorf("the default %q is not a whole number", d)
			}
			s.Default = n
		}
	case KindList:
		if !hasOld || old.Type != "string_list" {
			return s, fmt.Errorf("a list parameter can only be kept from an imported task")
		}
		return old, nil
	case KindText, KindWinPath, KindLinuxPath, KindChoice, KindPattern:
		s.Type = "string"
		if s.MaxLen, err = num("the longest value", r.MaxLen, 200); err != nil {
			return s, err
		}
		switch r.Kind {
		case KindWinPath:
			p := WinPathPattern
			s.Pattern = &p
		case KindLinuxPath:
			p := LinuxPathPattern
			s.Pattern = &p
		case KindPattern:
			if r.Pattern == "" {
				return s, fmt.Errorf("an own pattern needs the pattern")
			}
			p := r.Pattern
			s.Pattern = &p
		case KindChoice:
			longest := int64(1)
			for _, c := range strings.Split(strings.ReplaceAll(r.Choices, "\r", ""), "\n") {
				if c = strings.TrimSpace(c); c != "" {
					s.Enum = append(s.Enum, c)
					longest = max(longest, int64(len([]rune(c))))
				}
			}
			if len(s.Enum) == 0 {
				return s, fmt.Errorf("a list needs at least one choice, one per line")
			}
			s.MaxLen = &longest
		}
		if r.Default != "" {
			s.Default = r.Default
		}
	default:
		return s, fmt.Errorf("unknown kind %q", r.Kind)
	}
	return s, nil
}

// Form is what the task form posts.
type Form struct {
	Task         payload.Task
	Rows         []ParamRow // as typed, problems included
	AddToCatalog bool
	Problems     []string // what the form itself can say is wrong; the schema says the rest
}

// ParseForm reads the task form. base is the draft's stored task: what the form doesn't show (a sandbox profile,
// an expiry, a list parameter) is kept from it. The result may be an invalid task: Problems says what the form
// can't even express; Check says what the schema and the semantic rules refuse.
func ParseForm(v url.Values, base payload.Task) Form {
	f := Form{Task: base, AddToCatalog: v.Get("add_to_catalog") != ""}
	t := &f.Task
	text := func(k string) string { return strings.TrimSpace(v.Get(k)) }
	t.TaskID, t.Version, t.Name, t.Description = text("task_id"), text("version"), text("name"), text("description")
	t.Kind, t.Action, t.Artifact, t.ClientTarget = "script", "", nil, nil
	t.OS = nil
	for _, fam := range Families {
		if v.Get("os_"+fam) != "" {
			t.OS = append(t.OS, payload.TaskOS{Family: fam, MinVersion: text("osv_" + fam)})
		}
	}
	t.Interpreter = text("interpreter")
	// A browser posts a textarea with CR LF line ends; the script is signed with LF.
	t.Body = strings.ReplaceAll(v.Get("body"), "\r\n", "\n")
	if t.Body != "" && !strings.HasSuffix(t.Body, "\n") {
		t.Body += "\n"
	}
	t.Risk, t.RunAs, t.Network, t.Reboot = text("risk"), text("run_as"), text("network"), text("reboot")
	t.Output = payload.TaskOutput{Format: text("output")}
	t.Idempotent = v.Get("idempotent") != ""
	if n, err := strconv.ParseInt(text("timeout_s"), 10, 64); err == nil {
		t.TimeoutS = n
	} else {
		t.TimeoutS = 0
		f.Problems = append(f.Problems, "Stop after: give the seconds as a whole number")
	}
	n, _ := strconv.Atoi(v.Get("prows"))
	n = min(max(n, 0), MaxParams)
	old := base.Params
	t.Params = map[string]payload.ParamSpec{}
	for i := 0; i < n; i++ {
		p := "p" + strconv.Itoa(i) + "_"
		r := ParamRow{Name: text(p + "name"), Kind: v.Get(p + "kind"), Default: v.Get(p + "default"), MaxLen: v.Get(p + "maxlen"),
			Min: v.Get(p + "min"), Max: v.Get(p + "max"), Choices: v.Get(p + "choices"), Pattern: v.Get(p + "pattern"),
			Required: v.Get(p+"required") != ""}
		if v.Get(p+"remove") != "" || (r.Name == "" && v.Get("drop_empty") != "") {
			continue
		}
		f.Rows = append(f.Rows, r)
		if r.Name == "" {
			f.Problems = append(f.Problems, fmt.Sprintf("Parameter %d has no name", len(f.Rows)))
			continue
		}
		if !paramName.MatchString(r.Name) {
			f.Problems = append(f.Problems, fmt.Sprintf("Parameter name %q: a lower-case letter, then lower-case letters, digits or _", r.Name))
			continue
		}
		if _, dup := t.Params[r.Name]; dup {
			f.Problems = append(f.Problems, fmt.Sprintf("Two parameters are named %q", r.Name))
			continue
		}
		o, has := old[r.Name]
		s, err := r.spec(o, has)
		if err != nil {
			f.Problems = append(f.Problems, fmt.Sprintf("Parameter %s: %v", r.Name, err))
			continue
		}
		t.Params[r.Name] = s
		f.Rows[len(f.Rows)-1].Rule = row(r.Name, s).Rule
	}
	if v.Get("add_param") != "" && len(f.Rows) < MaxParams {
		f.Rows = append(f.Rows, ParamRow{Kind: KindText, MaxLen: "200"})
	}
	return f
}

// NextVersion suggests the version after v: the patch number plus one ("1.0.0" → "1.0.1"); anything else as it is.
func NextVersion(v string) string {
	var a, b, c int
	if n, _ := fmt.Sscanf(v, "%d.%d.%d", &a, &b, &c); n == 3 && fmt.Sprintf("%d.%d.%d", a, b, c) == v {
		return fmt.Sprintf("%d.%d.%d", a, b, c+1)
	}
	return v
}
