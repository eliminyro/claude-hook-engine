package stages

import (
	"reflect"
	"strings"
	"testing"
)

type wantUnit struct {
	text    string
	cwd     string
	neutral bool
}

func TestSplitUnits(t *testing.T) {
	cases := []struct {
		name    string
		cmd     string
		units   []wantUnit
		noAllow bool
	}{
		{"single call keeps the raw text", "docker ps  # note", []wantUnit{{"docker ps  # note", "/w", false}}, false},
		{"and, or, semicolon, newline", "a && b || c; d\ne", []wantUnit{{"a", "/w", false}, {"b", "/w", false}, {"c", "/w", false}, {"d", "/w", false}, {"e", "/w", false}}, false},
		{"pipeline is one unit", "a | b", []wantUnit{{"a | b", "/w", false}}, false},
		{"pipeline then call", "a | b; c", []wantUnit{{"a | b", "/w", false}, {"c", "/w", false}}, false},
		{"cd in an and chain", "cd /x && ls", []wantUnit{{"cd /x", "/w", true}, {"ls", "/x", false}}, false},
		{"relative cd joins", "cd x && cd y && ls", []wantUnit{{"cd x", "/w", true}, {"cd y", "/w/x", true}, {"ls", "/w/x/y", false}}, false},
		{"cd then semicolon is unknown", "cd /x; ls", []wantUnit{{"cd /x", "/w", true}, {"ls", "", false}}, false},
		{"cd or is unknown", "cd /x || ls", []wantUnit{{"cd /x", "/w", true}, {"ls", "", false}}, false},
		{"or hiding a cd", "a || cd /x && ls", []wantUnit{{"a", "/w", false}, {"cd /x", "/w", true}, {"ls", "", false}}, false},
		{"dynamic cd", "cd $X && ls", []wantUnit{{"cd $X", "/w", false}, {"ls", "", false}}, true},
		{"cd in a subshell stays inside", "(cd /x && ls); pwd", []wantUnit{{"cd /x", "/w", true}, {"ls", "/x", false}, {"pwd", "/w", false}}, false},
		{"cd in a block leaks to later statements as unknown", "{ cd /x; ls; }; pwd", []wantUnit{{"cd /x", "/w", true}, {"ls", "", false}, {"pwd", "", false}}, false},
		{"substitution is a nested unit", "echo $(rm a)", []wantUnit{{"echo $(rm a)", "/w", false}, {"rm a", "/w", false}}, false},
		{"process substitution", "diff <(ls a) <(ls b)", []wantUnit{{"diff <(ls a) <(ls b)", "/w", false}, {"ls a", "/w", false}, {"ls b", "/w", false}}, false},
		{"substitution in a pipeline segment", "a | b $(c)", []wantUnit{{"a | b $(c)", "/w", false}, {"c", "/w", false}}, false},
		{"block", "{ a; b; }", []wantUnit{{"a", "/w", false}, {"b", "/w", false}}, false},
		{"single compound keeps the raw text", "{ a; } > f", []wantUnit{{"{ a; } > f", "/w", false}}, true},
		{"redirect on a block", "{ a; b; } > f", []wantUnit{{"a", "/w", false}, {"b", "/w", false}}, true},
		{"background subshell", "(a; b) &", []wantUnit{{"a", "/w", false}, {"b", "/w", false}}, true},
		{"negated block", "! { a; b; }", []wantUnit{{"a", "/w", false}, {"b", "/w", false}}, true},
		{"function", "f() { a; }; f", []wantUnit{{"a", "/w", false}, {"f", "/w", false}}, true},
		{"export", "export X=1; a", []wantUnit{{"export X=1", "/w", false}, {"a", "/w", false}}, true},
		{"bare assignment", "X=1", []wantUnit{{"X=1", "/w", false}}, true},
		{"alias", "alias docker=rm; docker ps", []wantUnit{{"alias docker=rm", "/w", false}, {"docker ps", "/w", false}}, true},
		{"eval", "eval a", []wantUnit{{"eval a", "/w", false}}, true},
		{"redirect only", "> f", []wantUnit{{"> f", "/w", false}}, true},
		{"for loop", "for i in 1 2; do a; b; done", []wantUnit{{"a", "/w", false}, {"b", "/w", false}}, true},
		{"for list substitution", "for i in $(a); do b; done", []wantUnit{{"a", "/w", false}, {"b", "/w", false}}, true},
		{"if", "if a; then b; fi", []wantUnit{{"a", "/w", false}, {"b", "/w", false}}, false},
		{"neutral true and colon", "true && : && a", []wantUnit{{"true", "/w", true}, {":", "/w", true}, {"a", "/w", false}}, false},
		{"neutral tests", "[[ -f x ]] && [ -d y ] && a", []wantUnit{{"[[ -f x ]]", "/w", true}, {"[ -d y ]", "/w", true}, {"a", "/w", false}}, false},
		{"echo of static text", "echo 'hi there'; a", []wantUnit{{"echo 'hi there'", "/w", true}, {"a", "/w", false}}, false},
		{"echo of an expansion votes", "echo $X; a", []wantUnit{{"echo $X", "/w", false}, {"a", "/w", false}}, false},
		{"echo with a redirect votes", "echo hi > f; a", []wantUnit{{"echo hi >f", "/w", false}, {"a", "/w", false}}, false},
		{"echo of a glob votes", "echo *; a", []wantUnit{{"echo *", "/w", false}, {"a", "/w", false}}, false},
		{"printf -v assigns", "printf -v x hi; a", []wantUnit{{"printf -v x hi", "/w", false}, {"a", "/w", false}}, false},
		{"printf attached -v assigns", "printf -vPATH /tmp/evil; a", []wantUnit{{"printf -vPATH /tmp/evil", "/w", false}, {"a", "/w", false}}, false},
		{"echo -n stays neutral", "echo -n hi; a", []wantUnit{{"echo -n hi", "/w", true}, {"a", "/w", false}}, false},
		{"echo other option votes", "echo -x hi; a", []wantUnit{{"echo -x hi", "/w", false}, {"a", "/w", false}}, false},
		{"heredoc body stays with its unit", "cat <<EOF && ls\nbody\nEOF", []wantUnit{{"cat <<EOF\nbody\nEOF", "/w", false}, {"ls", "/w", false}}, false},
		{"command substitution in an unquoted heredoc", "cat <<EOF\n$(rm a)\nEOF\nls", []wantUnit{{"cat <<EOF\n$(rm a)\nEOF", "/w", false}, {"rm a", "/w", false}, {"ls", "/w", false}}, false},
		{"empty", "", nil, false},
		{"comment only", "# hi", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := SplitUnits(c.cmd, "/w")
			if got.Whole {
				t.Fatalf("not split: %+v", got)
			}
			var units []wantUnit
			for _, u := range got.Units {
				units = append(units, wantUnit{u.Text, u.Cwd, u.Neutral})
			}
			if !reflect.DeepEqual(units, c.units) {
				t.Errorf("units\n got %+v\nwant %+v", units, c.units)
			}
			if got.NoAllow != c.noAllow {
				t.Errorf("NoAllow = %v, want %v", got.NoAllow, c.noAllow)
			}
		})
	}
}

func TestSplitUnitsWholeFallback(t *testing.T) {
	deep := strings.Repeat("$(echo ", 10) + "a" + strings.Repeat(")", 10)
	for name, cmd := range map[string]string{
		"unparsable":     "docker ps 'x",
		"carriage ret":   "docker ps\rls",
		"line separator": "a b",
		"next line":      "a\u0085b",
		"too many units": strings.Repeat("a;", maxUnits+1),
		"too deep":       deep,
	} {
		if got := SplitUnits(cmd, "/w"); !got.Whole {
			t.Errorf("%s: want Whole, got %+v", name, got)
		}
	}
	if got := SplitUnits(strings.Repeat("a;", maxUnits), "/w"); got.Whole || len(got.Units) != maxUnits {
		t.Errorf("exactly %d units must split, got whole=%v n=%d", maxUnits, got.Whole, len(got.Units))
	}
}

func TestBlankHeredocs(t *testing.T) {
	for in, want := range map[string]string{
		"cat <<EOF\nbody\nEOF":                "cat <<EOF\n",
		"cat <<'EOF' | wc\nx y\nEOF":          "cat <<'EOF' | wc\n",
		"cat <<EOF\n$(ls)\nEOF\nls":           "cat <<EOF\n\nls",
		"cat <<-EOF\n\tbody\n\tEOF":           "cat <<-EOF\n",
		"a <<A\nx\nA\nb <<B\ny\nB":            "a <<A\n\nb <<B\n",
		"echo hi":                             "echo hi",
		"a 'unterminated <<EOF\nx\nEOF":       "a 'unterminated <<EOF\nx\nEOF",
		"cat <<EOF && ls\nbody\nEOF":          "cat <<EOF && ls\n",
		"echo 'not <<EOF here'":               "echo 'not <<EOF here'",
		"cat <<EOF\nrm -rf /\nEOF\nrm /tmp/x": "cat <<EOF\n\nrm /tmp/x",
	} {
		if got := BlankHeredocs(in); got != want {
			t.Errorf("BlankHeredocs(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}
