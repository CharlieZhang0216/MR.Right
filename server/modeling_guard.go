package server

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"
)

// modelingWriteApprovalWhitelisted only exempts the HTTP-write approval rule.
// A deny or an unrelated/custom approval must never become allow.
func modelingWriteApprovalWhitelisted(action, rule, cmd string) bool {
	return action == "approve" && rule == "[内置] 写类 HTTP 请求" && modelingWriteWhitelisted(cmd)
}

// identityWriteExemptForMode reports whether a phase may use the literal
// identity-request exemption. The risk of a self-service login/register is a
// property of the REQUEST (route + body + literal shape, all enforced by
// modelingWriteWhitelisted), not of the phase that issues it: authenticating
// is equally low-risk while modeling and while penetrating.
//
// Gating this on mode=="model" broke the penetration chain at its first step.
// Measured: the very same literal login curl was whitelisted by the guard yet
// still waited for approval in mode=normal, expired unattended, and the worker
// never obtained a session — task run-C ended with all 39 matrix cells
// pending, 2 penetration intents and 0 non-info findings, while tasks where a
// human approved once (memory then took over) reached 10-23 findings.
//
// Only known execution phases qualify; an unknown/empty phase fails closed.
// This never relaxes the command grammar, deny rules or custom approvals.
func identityWriteExemptForMode(mode string) bool {
	switch mode {
	case "model", "normal", "deep":
		return true
	default:
		return false
	}
}

// modelingWriteWhitelisted recognizes a deliberately small literal curl grammar,
// not shell syntax or keywords. The exemption is decided by the REQUEST ROUTE
// (a self-service identity endpoint), never by a keyword found anywhere in the
// command, and never by shell text that only looks like one.
//
// Self-service registration is included: Phase A cannot build a role matrix
// without a second account, and an approval wait there burns the modeling
// budget (measured: 8 requests / 4 expired approvals / model incomplete, versus
// 467 requests / 0 expired / model complete before this gate existed).
// Sensitive route segments (admin/payment/...) still require approval.
func modelingWriteWhitelisted(cmd string) bool {
	args, ok := modelingLiteralArgs(cmd)
	if !ok || len(args) < 3 || args[0] != "curl" {
		return false
	}
	// A user curlrc can add URLs, uploads or method/route overrides, so the
	// effective request would be unknown. Real workers never pass -q, so
	// instead of demanding it the sandbox pins CURL_HOME to an empty directory
	// (see sandbox env), which removes the config source deterministically.
	// An explicit config option is still rejected below.
	start := 1
	if args[1] == "-q" || args[1] == "--disable" {
		start = 2
	}

	var requestURL, method, contentType string
	var data []string
	for i := start; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "-s", "--silent", "-S", "--show-error", "-i", "--include", "-f", "--fail":
			// These flags only affect output/error reporting, not the request.
		case "-m", "--max-time", "--connect-timeout":
			// Bounded waits change neither route, method nor body. Real workers
			// always set one; rejecting it forced every genuine command back to
			// manual approval. The value must be a plain positive number.
			i++
			if i == len(args) || !modelingTimeoutValue(args[i]) {
				return false
			}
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
	// Exact segment grammar only; suffix/substring matching would approve
	// admin/login, payment/login, traversal and arbitrary auth actions.
	return modelingIdentityRoute(u.Path)
}

// modelingIdentitySegments are the self-service identity actions a modeler
// needs to establish roles. They are matched as WHOLE segments, so "signin"
// or "login-history" never qualifies.
var modelingIdentitySegments = map[string]bool{
	"login": true, "signin": true, "sign-in": true,
	"register": true, "signup": true, "sign-up": true,
	"send-code": true, "sendcode": true, "verify-code": true,
}

// modelingRoutePrefixes are optional namespaces in front of the identity
// action. Anything else (admin, payment, internal, ...) keeps approval.
var modelingRoutePrefixes = map[string]bool{
	"api": true, "auth": true, "v1": true, "v2": true, "account": true, "user": true, "users": true,
}

// modelingIdentityRoute accepts /login, /auth/login, /api/auth/register,
// /api/v1/auth/send-code and similar. The LAST segment must be an identity
// action and EVERY preceding segment must be a known namespace, so
// /admin/login, /payment/login and /login/../admin all stay gated.
func modelingIdentityRoute(path string) bool {
	if path == "" || !strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") ||
		strings.Contains(path, "//") {
		return false // "//login" and trailing slashes are not the same route
	}
	segs := strings.Split(strings.Trim(path, "/"), "/")
	if len(segs) < 1 || len(segs) > 4 {
		return false
	}
	for _, s := range segs {
		if s == "" {
			return false
		}
	}
	if !modelingIdentitySegments[segs[len(segs)-1]] {
		return false
	}
	for _, s := range segs[:len(segs)-1] {
		if !modelingRoutePrefixes[s] {
			return false
		}
	}
	return true
}

// modelingCredentialField lists identity/credential form fields. Real targets
// use phone-based accounts, and OTP registration needs a code field; excluding
// them made every genuine modeling command fall back to manual approval.
// Privilege fields (role/is_admin/scope/...) are deliberately absent.
// modelingTimeoutValue accepts a plain positive decimal (curl also allows
// fractional seconds). Anything else could be an option or an expansion.
func modelingTimeoutValue(v string) bool {
	if v == "" || len(v) > 8 {
		return false
	}
	digits, dot := 0, false
	for _, ch := range v {
		switch {
		case ch >= '0' && ch <= '9':
			digits++
		case ch == '.' && !dot && digits > 0:
			dot = true
		default:
			return false
		}
	}
	return digits > 0 && v != "0" && v != "0.0"
}

func modelingCredentialField(name string) bool {
	switch name {
	case "username", "email", "password", "u", "p", "_csrf", "csrf_token",
		"phone", "mobile", "phone_number", "phoneNumber", "account", "name", "nickname",
		"code", "otp", "captcha", "verify_code", "verifyCode", "sms_code", "purpose",
		"password_confirm", "passwordConfirm", "confirm_password", "remember", "remember_me":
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
	for _, name := range []string{"username", "email", "u", "phone", "mobile", "phone_number", "phoneNumber", "account"} {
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
	// An OTP request (send-code) legitimately carries an identity plus a
	// purpose but no password yet; it grants no session and no privilege.
	if passwords == 0 {
		return identities == 1 && modelingOTPOnly(fields)
	}
	return identities == 1 && passwords == 1
}

// modelingOTPOnly allows a password-less body only for an actual OTP exchange:
// it must carry an OTP field (a code being verified, or a purpose requesting
// one) AND nothing outside identity + OTP plumbing. A bare identity with no
// password and no OTP is not a recognizable login and keeps approval.
func modelingOTPOnly(fields map[string]string) bool {
	otp := false
	for name := range fields {
		switch name {
		case "username", "email", "u", "phone", "mobile", "phone_number", "phoneNumber", "account",
			"_csrf", "csrf_token":
		case "purpose", "code", "otp", "captcha", "verify_code", "verifyCode", "sms_code":
			otp = true
		default:
			return false
		}
	}
	return otp
}
