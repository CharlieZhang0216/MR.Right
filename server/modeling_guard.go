package server

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"
)

// modelingWriteApprovalWhitelisted only exempts the HTTP-write approval rule.
// The caller must still verify that the intent is in modeling mode. In
// particular, a deny or an unrelated/custom approval must never become allow.
func modelingWriteApprovalWhitelisted(action, rule, cmd string) bool {
	return action == "approve" && rule == "[内置] 写类 HTTP 请求" && modelingWriteWhitelisted(cmd)
}

// modelingWriteWhitelisted recognizes a deliberately small literal curl grammar,
// not shell syntax or keywords. Registration and generic creation stay subject
// to approval: their effects cannot be established from a command string.
func modelingWriteWhitelisted(cmd string) bool {
	args, ok := modelingLiteralArgs(cmd)
	// curl loads a default config unless -q/--disable is its first argument.
	// That config may add URLs, uploads, or method/route overrides.
	if !ok || len(args) < 3 || args[0] != "curl" || (args[1] != "-q" && args[1] != "--disable") {
		return false
	}

	var requestURL, method, contentType string
	var data []string
	for i := 2; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "-s", "--silent", "-S", "--show-error", "-i", "--include", "-f", "--fail":
			// These flags only affect output/error reporting, not the request.
		case "-X", "--request", "-H", "--header", "-d", "--data", "--data-raw", "--data-urlencode":
			i++
			if i == len(args) || args[i] == "" {
				return false
			}
			value := args[i]
			switch arg {
			case "-X", "--request":
				if method != "" || value != "POST" {
					return false
				}
				method = value
			case "-H", "--header":
				// Arbitrary headers can override the host, route or method, and
				// @header-file reads local files. Only a single content type is safe.
				if contentType != "" {
					return false
				}
				name, headerValue, found := strings.Cut(value, ":")
				if !found || !strings.EqualFold(name, "Content-Type") {
					return false
				}
				contentType = strings.TrimSpace(headerValue)
				if contentType != "application/json" && contentType != "application/x-www-form-urlencoded" {
					return false
				}
			case "--data-urlencode":
				// Only name=literal-value is accepted. @file and name@file
				// have different curl semantics and must not read local files.
				name, literal, found := strings.Cut(value, "=")
				if !found || !modelingCredentialField(name) {
					return false
				}
				data = append(data, name+"="+url.QueryEscape(literal))
			default:
				if strings.HasPrefix(value, "@") {
					return false
				}
				data = append(data, value)
			}
		default:
			// No abbreviations, attached/combined options, --url, --next,
			// redirects, config/proxy options, cookies, uploads or file output.
			if strings.HasPrefix(arg, "-") || requestURL != "" || !modelingLoginURL(arg) {
				return false
			}
			requestURL = arg
		}
	}
	if requestURL == "" || len(data) == 0 {
		return false
	}
	// Curl's data options imply POST when no explicit request method is given.
	if method != "" && method != "POST" {
		return false
	}
	return modelingLoginBody(data, contentType)
}

// modelingLiteralArgs accepts only whitespace-separated words or whole quoted
// words. It never evaluates expansions. Escapes, quote concatenation, comments,
// controls and shell operators outside quotes all fail closed.
func modelingLiteralArgs(cmd string) ([]string, bool) {
	for _, ch := range cmd {
		if ch == '\\' || ch == '$' || ch == '`' || ch == '#' || ch == 127 || (ch < 32 && ch != '\t') {
			return nil, false
		}
	}
	var args []string
	for i := 0; i < len(cmd); {
		if cmd[i] == ' ' || cmd[i] == '\t' {
			i++
			continue
		}
		start := i
		if cmd[i] == '\'' || cmd[i] == '"' {
			quote := cmd[i]
			i++
			start = i
			for i < len(cmd) && cmd[i] != quote {
				if cmd[i] == '\t' {
					return nil, false
				}
				i++
			}
			if i == len(cmd) {
				return nil, false
			}
			args = append(args, cmd[start:i])
			i++
			if i < len(cmd) && cmd[i] != ' ' && cmd[i] != '\t' {
				return nil, false
			}
		} else {
			for i < len(cmd) && cmd[i] != ' ' && cmd[i] != '\t' {
				if strings.ContainsRune("'\"|;&<>(){}[]*?!~", rune(cmd[i])) {
					return nil, false
				}
				i++
			}
			args = append(args, cmd[start:i])
		}
	}
	return args, len(args) > 0
}

func modelingLoginURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" ||
		u.User != nil || u.Host == "" || u.Hostname() == "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || strings.ContainsAny(raw, "%#[]{}\\") {
		return false
	}
	// Require an ASCII DNS/IPv4 host with an optional numeric port. This also
	// excludes curl URL globbing and disagreements about host interpretation.
	for _, ch := range u.Hostname() {
		if !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') &&
			!(ch >= '0' && ch <= '9') && ch != '.' && ch != '-' {
			return false
		}
	}
	if strings.Contains(u.Host, ":") {
		port := u.Port()
		if port == "" {
			return false
		}
		for _, ch := range port {
			if ch < '0' || ch > '9' {
				return false
			}
		}
	}
	// Exact paths only; suffix/substring matching would approve admin/login,
	// payment/login, traversal, encoded paths and arbitrary auth actions.
	switch u.Path {
	case "/login", "/auth/login", "/api/login", "/api/auth/login":
		return true
	default:
		return false
	}
}

func modelingCredentialField(name string) bool {
	switch name {
	case "username", "email", "password", "u", "p", "_csrf", "csrf_token":
		return true
	default:
		return false
	}
}

func modelingLoginBody(data []string, contentType string) bool {
	fields := make(map[string]string)
	if contentType == "application/json" {
		if len(data) != 1 {
			return false
		}
		dec := json.NewDecoder(strings.NewReader(data[0]))
		start, err := dec.Token()
		if err != nil || start != json.Delim('{') {
			return false
		}
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			if err != nil || !ok || !modelingCredentialField(name) {
				return false
			}
			if _, duplicate := fields[name]; duplicate {
				return false
			}
			var value string
			if err := dec.Decode(&value); err != nil {
				return false
			}
			fields[name] = value
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return false
		}
		if _, err := dec.Token(); err != io.EOF {
			return false
		}
	} else {
		form, err := url.ParseQuery(strings.Join(data, "&"))
		if err != nil {
			return false
		}
		for name, values := range form {
			if !modelingCredentialField(name) || len(values) != 1 {
				return false
			}
			fields[name] = values[0]
		}
	}
	for _, value := range fields {
		if value == "" {
			return false
		}
		for _, ch := range value {
			if ch < 32 || ch == 127 {
				return false
			}
		}
	}
	identities := 0
	for _, name := range []string{"username", "email", "u"} {
		if fields[name] != "" {
			identities++
		}
	}
	passwords := 0
	for _, name := range []string{"password", "p"} {
		if fields[name] != "" {
			passwords++
		}
	}
	return identities == 1 && passwords == 1
}
