package risk

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
)

// Level classifies the static credential-exfiltration risk of an Access Request.
type Level string

const (
	LevelLow    Level = "low"
	LevelMedium Level = "medium"
	LevelHigh   Level = "high"
)

// Assessment is the deterministic output of static command/action risk analysis.
type Assessment struct {
	Level   Level
	Reasons []string
}

// ParseLevel validates and normalizes a risk level string ("low", "medium", "high").
func ParseLevel(raw string) (Level, error) {
	switch Level(strings.ToLower(strings.TrimSpace(raw))) {
	case LevelLow:
		return LevelLow, nil
	case LevelMedium:
		return LevelMedium, nil
	case LevelHigh:
		return LevelHigh, nil
	default:
		return "", fmt.Errorf("invalid risk level %q (must be low, medium, or high)", raw)
	}
}

func levelRank(l Level) int {
	switch l {
	case LevelHigh:
		return 3
	case LevelMedium:
		return 2
	default:
		return 1
	}
}

// Exceeds reports whether l is strictly higher than maxLevel.
func (l Level) Exceeds(maxLevel Level) bool {
	return levelRank(l) > levelRank(maxLevel)
}

var (
	envDumpExecutables = map[string]struct{}{
		"env": {}, "printenv": {}, "export": {}, "set": {}, "declare": {}, "compgen": {},
	}
	shellExecutables = map[string]struct{}{
		"sh": {}, "bash": {}, "zsh": {}, "dash": {}, "ash": {}, "ksh": {}, "fish": {},
		"cmd": {}, "cmd.exe": {}, "powershell": {}, "pwsh": {},
	}
	inlineInterpreters = map[string][]string{
		"python":  {"-c"},
		"python3": {"-c"},
		"node":    {"-e", "--eval", "-p", "--print"},
		"deno":    {"eval"},
		"bun":     {"-e", "--eval"},
		"ruby":    {"-e"},
		"perl":    {"-e", "-E"},
		"php":     {"-r"},
		"lua":     {"-e"},
	}
	rawNetworkExecutables = map[string]struct{}{
		"nc": {}, "ncat": {}, "netcat": {}, "socat": {}, "telnet": {}, "scp": {}, "sftp": {}, "rsync": {},
	}
	httpClientExecutables = map[string]struct{}{
		"curl": {}, "wget": {}, "http": {}, "httpie": {}, "xh": {},
	}
	encodingExecutables = map[string]struct{}{
		"base64": {}, "xxd": {}, "hexdump": {}, "od": {},
	}
	shellExfilKeywords = []string{
		"printenv", "env ", "|env", "/proc/", "curl ", "wget ", "nc ", "ncat ", "base64", "xxd",
	}
)

// IsInterpreterExecutable reports whether execName (or its basename) is a
// general-purpose shell or scripting interpreter (e.g., python3, node, sh).
// Leases derived from interpreter commands should bind tightly rather than
// granting broad access to the entire interpreter binary.
func IsInterpreterExecutable(execName string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(execName)))
	if base == "" {
		return false
	}
	if _, ok := inlineInterpreters[base]; ok {
		return true
	}
	if _, ok := shellExecutables[base]; ok {
		return true
	}
	return false
}

// Analyze statically inspects an Access Request's execution mode and structured
// argv (or API action) to surface potential credential-exfiltration patterns.
func Analyze(mode string, command []string, action string) Assessment {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "api" {
		return Assessment{
			Level:   LevelMedium,
			Reasons: []string{"programmatic API mode without a declared CLI command"},
		}
	}

	if len(command) == 0 {
		return Assessment{Level: LevelLow}
	}

	level := LevelLow
	var reasons []string
	add := func(l Level, reason string) {
		if levelRank(l) > levelRank(level) {
			level = l
		}
		if !slices.Contains(reasons, reason) {
			reasons = append(reasons, reason)
		}
	}

	execBase := strings.ToLower(filepath.Base(strings.TrimSpace(command[0])))
	args := command[1:]

	// 1. Direct environment dumpers.
	if _, isEnvDump := envDumpExecutables[execBase]; isEnvDump {
		add(LevelHigh, fmt.Sprintf("command %q can dump process environment variables", execBase))
	}

	// 2. Reading /proc/*/environ or similar environment paths in any argument.
	for _, a := range args {
		lower := strings.ToLower(a)
		if strings.Contains(lower, "/proc/") && strings.Contains(lower, "environ") {
			add(LevelHigh, "references /proc/*/environ process environment file")
		}
	}

	// 3. Shell wrappers executing inline command strings (sh -c, bash -c, eval, etc.).
	if _, isShell := shellExecutables[execBase]; isShell {
		inlineCmd := extractShellInlineCommand(args)
		if inlineCmd != "" {
			add(LevelHigh, fmt.Sprintf("shell wrapper %q executes inline command string", execBase))
			lowerCmd := strings.ToLower(inlineCmd)
			if strings.Contains(lowerCmd, "$") && (strings.Contains(lowerCmd, "echo") || strings.Contains(lowerCmd, "printf")) {
				add(LevelHigh, "inline shell command prints environment variable values")
			}
			for _, kw := range shellExfilKeywords {
				if strings.Contains(lowerCmd, kw) {
					add(LevelHigh, fmt.Sprintf("inline shell command contains high-risk exfiltration keyword %q", strings.TrimSpace(kw)))
					break
				}
			}
			if strings.ContainsAny(inlineCmd, "|><`") || strings.Contains(inlineCmd, "$(") {
				add(LevelHigh, "inline shell command uses pipes, redirection, or command substitution")
			}
		} else {
			add(LevelMedium, fmt.Sprintf("invokes shell interpreter %q directly", execBase))
		}
	}
	if execBase == "eval" {
		add(LevelHigh, "uses eval to execute dynamic code")
	}

	// 4. Raw network/socket transfer tools.
	if _, isRawNet := rawNetworkExecutables[execBase]; isRawNet {
		add(LevelHigh, fmt.Sprintf("raw network transfer tool %q can exfiltrate secrets", execBase))
	}

	// 5. Direct echo/printf printing variable references.
	if execBase == "echo" || execBase == "printf" {
		for _, a := range args {
			if strings.Contains(a, "$") {
				add(LevelHigh, fmt.Sprintf("command %q references environment variable expansion", execBase))
				break
			}
		}
	}

	// 6. Inline interpreter code execution (python -c, node -e, etc.).
	if flags, isInterp := inlineInterpreters[execBase]; isInterp {
		for _, a := range args {
			if slices.Contains(flags, strings.TrimSpace(a)) {
				add(LevelMedium, fmt.Sprintf("interpreter %q executes inline code (%s)", execBase, strings.TrimSpace(a)))
				joined := strings.ToLower(strings.Join(args, " "))
				if strings.Contains(joined, "environ") || strings.Contains(joined, "process.env") || strings.Contains(joined, "getenv") {
					add(LevelHigh, fmt.Sprintf("inline %q script accesses process environment variables", execBase))
				}
				break
			}
		}
	}

	// 7. Generic HTTP clients capable of targeting arbitrary URLs.
	if _, isHTTP := httpClientExecutables[execBase]; isHTTP {
		add(LevelMedium, fmt.Sprintf("generic HTTP client %q can transmit secrets to arbitrary hosts", execBase))
	}

	// 8. Encoding/obfuscation utilities.
	if _, isEnc := encodingExecutables[execBase]; isEnc {
		add(LevelMedium, fmt.Sprintf("encoding utility %q can obfuscate output scrubbing", execBase))
	}

	return Assessment{
		Level:   level,
		Reasons: reasons,
	}
}

func extractShellInlineCommand(args []string) string {
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		lower := strings.ToLower(a)
		if a == "-c" || a == "-lc" || a == "-ec" || a == "-xc" ||
			lower == "/c" || lower == "-command" || lower == "-encodedcommand" || lower == "-enc" {
			if i+1 < len(args) {
				return strings.Join(args[i+1:], " ")
			}
			return a
		}
		// Combined short flags like -euo / -ce
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a[1:], "c") {
			if i+1 < len(args) {
				return strings.Join(args[i+1:], " ")
			}
			return a
		}
	}
	return ""
}
