package approvals

import "strconv"

// replaySemantics observes only the existing handlers' structural completion
// fields. Strings such as stdout/output/error/d are skipped without buffering;
// keys and scalars are capped at 32 bytes, even for arbitrarily large output.
type replaySemantics struct {
	path      string
	json      replayJSONMetadata
	prefix    [5]byte
	prefixLen int
	dataLine  bool
	exitSeen  bool
	exitCode  int
}

func (s *replaySemantics) write(p []byte) {
	switch s.path {
	case "/api/terminal/run", "/api/webshell/exec", "/api/webshell/file":
		for _, b := range p {
			s.json.byte(b)
		}
	case "/api/terminal/run/stream":
		for _, b := range p {
			if b == '\n' {
				if s.dataLine && s.json.complete() && s.json.eventType == "exit" && s.json.codeKnown {
					s.exitSeen, s.exitCode = true, s.json.code
				}
				s.prefixLen, s.dataLine = 0, false
				s.json = replayJSONMetadata{}
				continue
			}
			if s.prefixLen < len(s.prefix) {
				s.prefix[s.prefixLen] = b
				s.prefixLen++
				if s.prefixLen == len(s.prefix) {
					s.dataLine = string(s.prefix[:]) == "data:"
				}
				continue
			}
			if s.dataLine {
				s.json.byte(b)
			}
		}
	}
}

// result returns applicability, complete metadata, business success, exit code.
// C2's queued task state is deliberately not interpreted as execution outcome.
func (s *replaySemantics) result() (bool, bool, bool, *int) {
	switch s.path {
	case "/api/terminal/run":
		c := s.json.exitCode
		return true, s.json.complete() && s.json.exitKnown, c == 0, &c
	case "/api/webshell/exec", "/api/webshell/file":
		return true, s.json.complete() && s.json.okKnown, s.json.ok, nil
	case "/api/terminal/run/stream":
		known, c := s.exitSeen, s.exitCode
		if s.dataLine && s.json.complete() && s.json.eventType == "exit" && s.json.codeKnown {
			known, c = true, s.json.code
		}
		return true, known, c == 0, &c
	default:
		return false, true, true, nil
	}
}

// This is a bounded observer for server-generated JSON, not a JSON validator.
// Only top-level keys are observed; escaped/unrecognized keys are ignored.
type replayJSONMetadata struct {
	depth                                                int
	started, quoted, escaped, keyExpected, valueExpected bool
	role                                                 byte // 1: key; 2: t value; 0: discarded string
	key                                                  string
	token                                                [32]byte
	length                                               int
	long, scalar                                         bool
	exitKnown, okKnown, codeKnown                        bool
	exitCode, code                                       int
	ok                                                   bool
	eventType                                            string
}

func (m *replayJSONMetadata) complete() bool {
	return m.started && m.depth == 0 && !m.quoted && !m.scalar
}
func (m *replayJSONMetadata) append(b byte) {
	if m.length < len(m.token) {
		m.token[m.length] = b
		m.length++
	} else {
		m.long = true
	}
}
func (m *replayJSONMetadata) scalarEnd() {
	if !m.long {
		v := string(m.token[:m.length])
		switch m.key {
		case "exit_code":
			if c, err := strconv.Atoi(v); err == nil {
				m.exitKnown, m.exitCode = true, c
			}
		case "c":
			if c, err := strconv.Atoi(v); err == nil {
				m.codeKnown, m.code = true, c
			}
		case "ok":
			if v == "true" || v == "false" {
				m.okKnown, m.ok = true, v == "true"
			}
		}
	}
	m.scalar = false
	m.length = 0
	m.long = false
}

func (m *replayJSONMetadata) byte(b byte) {
	if m.quoted {
		if m.escaped {
			m.escaped = false
			return
		}
		if b == '\\' {
			m.escaped = true
			if m.role != 0 {
				m.long = true
			}
			return
		}
		if b == '"' {
			if m.role == 1 {
				m.key = ""
				m.keyExpected = false
			}
			if !m.long {
				if m.role == 1 {
					m.key = string(m.token[:m.length])
					m.keyExpected = false
				} else if m.role == 2 {
					m.eventType = string(m.token[:m.length])
				}
			}
			m.quoted = false
			m.role = 0
			m.length = 0
			m.long = false
			return
		}
		if m.role != 0 {
			m.append(b)
		}
		return
	}
	if m.scalar {
		switch b {
		case ',', '}', ']', ' ', '\r', '\n', '\t':
			m.scalarEnd()
		default:
			m.append(b)
			return
		}
	}
	switch b {
	case '"':
		m.quoted = true
		m.length = 0
		m.long = false
		m.role = 0
		if m.depth == 1 && m.keyExpected {
			m.role = 1
		} else if m.depth == 1 && m.valueExpected && m.key == "t" {
			m.role = 2
		}
		m.valueExpected = false
	case '{', '[':
		m.depth++
		m.valueExpected = false
		if m.depth == 1 && b == '{' {
			m.started = true
			m.keyExpected = true
		}
	case '}', ']':
		m.depth--
	case ',':
		if m.depth == 1 {
			m.keyExpected = true
			m.valueExpected = false
			m.key = ""
		}
	case ':':
		if m.depth == 1 {
			m.valueExpected = true
		}
	case ' ', '\r', '\n', '\t':
	default:
		if m.depth == 1 && m.valueExpected {
			if m.key == "exit_code" || m.key == "ok" || m.key == "c" {
				m.scalar = true
				m.length = 0
				m.long = false
				m.append(b)
			}
			m.valueExpected = false
		}
	}
}
