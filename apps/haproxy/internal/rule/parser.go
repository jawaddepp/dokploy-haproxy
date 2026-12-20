package rule

import (
	"fmt"
	"regexp"
	"strings"
)

type NodeKind int

const (
	NodeMatcher NodeKind = iota
	NodeAnd
	NodeOr
	NodeNot
)

type Node struct {
	Kind  NodeKind
	Name  string
	Args  []string
	Left  *Node
	Right *Node
}

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokIdent
	tokString
	tokLParen
	tokRParen
	tokComma
	tokAnd
	tokOr
	tokNot
)

type token struct {
	kind tokenKind
	val  string
}

func tokenize(input string) ([]token, error) {
	var tokens []token
	i := 0
	n := len(input)

	for i < n {
		ch := input[i]
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			i++
			continue
		}
		switch ch {
		case '(':
			tokens = append(tokens, token{kind: tokLParen, val: "("})
			i++
		case ')':
			tokens = append(tokens, token{kind: tokRParen, val: ")"})
			i++
		case ',':
			tokens = append(tokens, token{kind: tokComma, val: ","})
			i++
		case '!':
			tokens = append(tokens, token{kind: tokNot, val: "!"})
			i++
		case '&':
			if i+1 < n && input[i+1] == '&' {
				tokens = append(tokens, token{kind: tokAnd, val: "&&"})
				i += 2
			} else {
				return nil, fmt.Errorf("unexpected '&' at position %d", i)
			}
		case '|':
			if i+1 < n && input[i+1] == '|' {
				tokens = append(tokens, token{kind: tokOr, val: "||"})
				i += 2
			} else {
				return nil, fmt.Errorf("unexpected '|' at position %d", i)
			}
		case '`':
			end := strings.IndexByte(input[i+1:], '`')
			if end < 0 {
				return nil, fmt.Errorf("unterminated backtick string at position %d", i)
			}
			tokens = append(tokens, token{kind: tokString, val: input[i+1 : i+1+end]})
			i += end + 2
		case '"', '\'':
			quote := ch
			i++
			var sb strings.Builder
			closed := false
			for i < n {
				c := input[i]
				if c == '\\' && i+1 < n {
					sb.WriteByte(input[i+1])
					i += 2
					continue
				}
				if c == quote {
					closed = true
					i++
					break
				}
				sb.WriteByte(c)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated quoted string")
			}
			tokens = append(tokens, token{kind: tokString, val: sb.String()})
		default:
			if isIdentStart(ch) {
				start := i
				for i < n && isIdentPart(input[i]) {
					i++
				}
				tokens = append(tokens, token{kind: tokIdent, val: input[start:i]})
			} else {
				return nil, fmt.Errorf("unexpected character %q at position %d", ch, i)
			}
		}
	}

	tokens = append(tokens, token{kind: tokEOF})
	return tokens, nil
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

const (
	maxRuleLength = 8192
	maxParseDepth = 64
)

type parser struct {
	tokens []token
	pos    int
	depth  int
}

func Parse(input string) (*Node, error) {
	if len(input) > maxRuleLength {
		return nil, fmt.Errorf("rule exceeds maximum length of %d bytes", maxRuleLength)
	}
	if strings.TrimSpace(input) == "" {
		return nil, fmt.Errorf("empty rule")
	}
	tokens, err := tokenize(input)
	if err != nil {
		return nil, err
	}
	p := &parser{tokens: tokens}
	node, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tokEOF {
		return nil, fmt.Errorf("unexpected token %q", p.peek().val)
	}
	return node, nil
}

func (p *parser) peek() token {
	return p.tokens[p.pos]
}

func (p *parser) next() token {
	t := p.tokens[p.pos]
	if p.pos < len(p.tokens)-1 {
		p.pos++
	}
	return t
}

func (p *parser) parseOr() (*Node, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokOr {
		p.next()
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &Node{Kind: NodeOr, Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseAnd() (*Node, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.peek().kind == tokAnd {
		p.next()
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = &Node{Kind: NodeAnd, Left: left, Right: right}
	}
	return left, nil
}

func (p *parser) parseUnary() (*Node, error) {
	if p.peek().kind == tokNot {
		p.depth++
		if p.depth > maxParseDepth {
			return nil, fmt.Errorf("rule exceeds maximum nesting depth of %d", maxParseDepth)
		}
		p.next()
		inner, err := p.parseUnary()
		p.depth--
		if err != nil {
			return nil, err
		}
		return &Node{Kind: NodeNot, Left: inner}, nil
	}
	return p.parsePrimary()
}

func (p *parser) parsePrimary() (*Node, error) {
	t := p.peek()
	if t.kind == tokLParen {
		p.depth++
		if p.depth > maxParseDepth {
			return nil, fmt.Errorf("rule exceeds maximum nesting depth of %d", maxParseDepth)
		}
		p.next()
		inner, err := p.parseOr()
		p.depth--
		if err != nil {
			return nil, err
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("expected ')' got %q", p.peek().val)
		}
		p.next()
		return inner, nil
	}
	if t.kind == tokIdent {
		name := p.next().val
		if p.peek().kind != tokLParen {
			return nil, fmt.Errorf("expected '(' after matcher %q", name)
		}
		p.next()
		var args []string
		if p.peek().kind != tokRParen {
			for {
				arg := p.next()
				if arg.kind != tokString && arg.kind != tokIdent {
					return nil, fmt.Errorf("expected argument for %s, got %q", name, arg.val)
				}
				args = append(args, arg.val)
				if p.peek().kind == tokComma {
					p.next()
					continue
				}
				break
			}
		}
		if p.peek().kind != tokRParen {
			return nil, fmt.Errorf("expected ')' closing %s", name)
		}
		p.next()
		return &Node{Kind: NodeMatcher, Name: name, Args: args}, nil
	}
	return nil, fmt.Errorf("unexpected token %q", t.val)
}

type Literal struct {
	Negated bool
	Matcher *Node
}

// Clause is an AND of literals; DNF is an OR of clauses.
type Clause []Literal

const maxDNFClauses = 64

func ToDNF(n *Node) ([]Clause, error) {
	nnf, err := toNNF(n, false, 0)
	if err != nil {
		return nil, err
	}
	return expandDNF(nnf, 0)
}

func toNNF(n *Node, negate bool, depth int) (*Node, error) {
	if depth > maxParseDepth*2 {
		return nil, fmt.Errorf("rule exceeds maximum AST depth")
	}
	switch n.Kind {
	case NodeNot:
		return toNNF(n.Left, !negate, depth+1)
	case NodeAnd:
		l, err := toNNF(n.Left, negate, depth+1)
		if err != nil {
			return nil, err
		}
		r, err := toNNF(n.Right, negate, depth+1)
		if err != nil {
			return nil, err
		}
		if negate {
			return &Node{Kind: NodeOr, Left: l, Right: r}, nil
		}
		return &Node{Kind: NodeAnd, Left: l, Right: r}, nil
	case NodeOr:
		l, err := toNNF(n.Left, negate, depth+1)
		if err != nil {
			return nil, err
		}
		r, err := toNNF(n.Right, negate, depth+1)
		if err != nil {
			return nil, err
		}
		if negate {
			return &Node{Kind: NodeAnd, Left: l, Right: r}, nil
		}
		return &Node{Kind: NodeOr, Left: l, Right: r}, nil
	default:
		if negate {
			return &Node{Kind: NodeNot, Left: n}, nil
		}
		return n, nil
	}
}

func expandDNF(n *Node, depth int) ([]Clause, error) {
	if depth > maxParseDepth*2 {
		return nil, fmt.Errorf("rule exceeds maximum expansion depth")
	}
	switch n.Kind {
	case NodeMatcher:
		return []Clause{{{Negated: false, Matcher: n}}}, nil
	case NodeNot:
		return []Clause{{{Negated: true, Matcher: n.Left}}}, nil
	case NodeOr:
		l, err := expandDNF(n.Left, depth+1)
		if err != nil {
			return nil, err
		}
		r, err := expandDNF(n.Right, depth+1)
		if err != nil {
			return nil, err
		}
		if len(l)+len(r) > maxDNFClauses {
			return nil, fmt.Errorf("rule expands beyond %d clauses", maxDNFClauses)
		}
		return append(l, r...), nil
	case NodeAnd:
		l, err := expandDNF(n.Left, depth+1)
		if err != nil {
			return nil, err
		}
		r, err := expandDNF(n.Right, depth+1)
		if err != nil {
			return nil, err
		}
		if len(l)*len(r) > maxDNFClauses {
			return nil, fmt.Errorf("rule expands beyond %d clauses", maxDNFClauses)
		}
		out := make([]Clause, 0, len(l)*len(r))
		for _, lc := range l {
			for _, rc := range r {
				combined := make(Clause, 0, len(lc)+len(rc))
				combined = append(combined, lc...)
				combined = append(combined, rc...)
				out = append(out, combined)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("invalid AST node kind %d", n.Kind)
	}
}

// ExtractHosts extracts literal Host() and HostSNI() hostnames for ACME certificate issuance.
func ExtractHosts(ruleStr string) []string {
	node, err := Parse(ruleStr)
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var hosts []string
	var walk func(*Node)
	walk = func(n *Node) {
		if n == nil {
			return
		}
		if n.Kind == NodeNot {
			// Never derive positive hostnames / ACME certificates from negated `!Host(...)` clauses.
			return
		}
		if n.Kind == NodeMatcher {
			name := strings.ToLower(n.Name)
			if name == "host" || name == "hostsni" {
				for _, arg := range n.Args {
					h := strings.ToLower(strings.TrimSpace(arg))
					if h == "" || h == "*" {
						continue
					}
					if _, ok := seen[h]; !ok {
						seen[h] = struct{}{}
						hosts = append(hosts, h)
					}
				}
			}
		}
		walk(n.Left)
		walk(n.Right)
	}
	walk(node)
	return hosts
}

// v2PlaceholderRe converts Traefik v2 `{name:pattern}` placeholders in HostRegexp/PathRegexp.
var v2PlaceholderRe = regexp.MustCompile(`\{([a-zA-Z0-9_-]+):([^}]+)\}`)
var v2BarePlaceholderRe = regexp.MustCompile(`\{([a-zA-Z0-9_-]+)\}`)

func ConvertTraefikRegexp(pattern string) string {
	return convertTraefikRegexp(pattern, false)
}

// ConvertTraefikRegexpNonCapturing translates `{name:pat}` to `(?:pat)` so it never shifts capture groups in replace-path.
func ConvertTraefikRegexpNonCapturing(pattern string) string {
	return convertTraefikRegexp(pattern, true)
}

func convertTraefikRegexp(pattern string, nonCapturing bool) string {
	if !strings.Contains(pattern, "{") {
		return pattern
	}
	groupRepl := "($2)"
	bareRepl := "([^/]+)"
	if nonCapturing {
		groupRepl = "(?:$2)"
		bareRepl = "(?:[^/]+)"
	}
	res := v2PlaceholderRe.ReplaceAllString(pattern, groupRepl)
	res = v2BarePlaceholderRe.ReplaceAllStringFunc(res, func(match string) string {
		inner := match[1 : len(match)-1]
		isDigits := true
		for i := 0; i < len(inner); i++ {
			if (inner[i] < '0' || inner[i] > '9') && inner[i] != ',' {
				isDigits = false
				break
			}
		}
		if isDigits {
			return match
		}
		return bareRepl
	})
	return res
}
