package logix

import "fmt"

type Contract struct {
	Name      string
	Functions []Function
	Events    []string
}
type Function struct {
	Name       string
	Parameters []Parameter
	Body       []Statement
	Permission string
}
type Parameter struct {
	Name string
	Type string
}
type Statement struct {
	Kind     string
	Key      string
	Operator string
	Value    Expression
}
type Expression struct {
	Identifier string
	Number     *int64
}

type parser struct {
	tokens []token
	at     int
}

func (p *parser) current() token { return p.tokens[p.at] }
func (p *parser) take(k tokenKind) (token, error) {
	t := p.current()
	if t.kind != k {
		return t, fmt.Errorf("expected token %d at %d, got %q", k, t.pos, t.text)
	}
	p.at++
	return t, nil
}

func Parse(src string) (Contract, error) {
	tokens, err := lex(src)
	if err != nil {
		return Contract{}, err
	}
	p := parser{tokens: tokens}
	if _, err = p.take(tContract); err != nil {
		return Contract{}, err
	}
	name, err := p.take(tIdent)
	if err != nil {
		return Contract{}, err
	}
	if _, err = p.take(tLBrace); err != nil {
		return Contract{}, err
	}
	c := Contract{Name: name.text}
	for p.current().kind != tRBrace {
		if p.current().kind == tEvent {
			p.at++
			name, eventErr := p.take(tIdent)
			if eventErr != nil {
				return Contract{}, eventErr
			}
			if _, eventErr = p.take(tSemicolon); eventErr != nil {
				return Contract{}, eventErr
			}
			c.Events = append(c.Events, name.text)
			continue
		}
		fn, err := p.function()
		if err != nil {
			return Contract{}, err
		}
		c.Functions = append(c.Functions, fn)
	}
	_, err = p.take(tRBrace)
	if err != nil {
		return Contract{}, err
	}
	if _, err = p.take(tEOF); err != nil {
		return Contract{}, err
	}
	return c, nil
}

func (p *parser) function() (Function, error) {
	if _, e := p.take(tFn); e != nil {
		return Function{}, e
	}
	name, e := p.take(tIdent)
	if e != nil {
		return Function{}, e
	}
	if _, e = p.take(tLParen); e != nil {
		return Function{}, e
	}
	f := Function{Name: name.text}
	for p.current().kind != tRParen {
		n, e := p.take(tIdent)
		if e != nil {
			return f, e
		}
		if _, e = p.take(tColon); e != nil {
			return f, e
		}
		if _, e = p.take(tInt); e != nil {
			return f, e
		}
		f.Parameters = append(f.Parameters, Parameter{Name: n.text, Type: "int"})
		if p.current().kind == tComma {
			p.at++
			continue
		}
		break
	}
	if _, e = p.take(tRParen); e != nil {
		return f, e
	}
	if p.current().kind == tPermission {
		p.at++
		permission, permissionErr := p.take(tIdent)
		if permissionErr != nil {
			return f, permissionErr
		}
		f.Permission = permission.text
	}
	if _, e = p.take(tLBrace); e != nil {
		return f, e
	}
	for p.current().kind != tRBrace {
		s, e := p.statement()
		if e != nil {
			return f, e
		}
		f.Body = append(f.Body, s)
	}
	p.at++
	return f, nil
}

func (p *parser) statement() (Statement, error) {
	if p.current().kind == tReturn {
		p.at++
		if _, e := p.take(tSemicolon); e != nil {
			return Statement{}, e
		}
		return Statement{Kind: "return"}, nil
	}
	if p.current().kind == tEmit {
		p.at++
		name, e := p.take(tIdent)
		if e != nil {
			return Statement{}, e
		}
		if _, e = p.take(tLParen); e != nil {
			return Statement{}, e
		}
		value, e := p.expression()
		if e != nil {
			return Statement{}, e
		}
		if _, e = p.take(tRParen); e != nil {
			return Statement{}, e
		}
		if _, e = p.take(tSemicolon); e != nil {
			return Statement{}, e
		}
		return Statement{Kind: "emit", Key: name.text, Value: value}, nil
	}
	if _, e := p.take(tState); e != nil {
		return Statement{}, e
	}
	key, e := p.take(tIdent)
	if e != nil {
		return Statement{}, e
	}
	op := p.current()
	if op.kind != tAssign && op.kind != tPlusAssign && op.kind != tMinusAssign {
		return Statement{}, fmt.Errorf("expected assignment at %d", op.pos)
	}
	p.at++
	value, e := p.expression()
	if e != nil {
		return Statement{}, e
	}
	if _, e = p.take(tSemicolon); e != nil {
		return Statement{}, e
	}
	return Statement{Kind: "state", Key: key.text, Operator: op.text, Value: value}, nil
}

func (p *parser) expression() (Expression, error) {
	value := Expression{}
	t := p.current()
	if t.kind == tIdent {
		value.Identifier = t.text
		p.at++
		return value, nil
	}
	if t.kind == tNumber {
		n, e := number(t)
		if e != nil {
			return Expression{}, e
		}
		value.Number = &n
		p.at++
		return value, nil
	}
	return Expression{}, fmt.Errorf("expected expression at %d", t.pos)
}
