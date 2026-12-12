package apps

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const Version = "logix-app/1"
const MaxSource = 12 * 1024
const Header = "logix 1"

var identifier = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_]{0,63}$")

type Param struct {
	Name string `json:"name"`
	Type string `json:"type"`
}
type Expr struct {
	Op     string `json:"op"`
	Text   string `json:"text,omitempty"`
	Number int64  `json:"int,omitempty"`
	Args   []Expr `json:"args,omitempty"`
}
type Statement struct {
	Op   string      `json:"op"`
	Name string      `json:"name,omitempty"`
	Expr Expr        `json:"expr"`
	Then []Statement `json:"then,omitempty"`
	Else []Statement `json:"else,omitempty"`
}
type Function struct {
	Params []Param     `json:"params"`
	Body   []Statement `json:"body"`
}
type Program struct {
	Compiler  string              `json:"compiler"`
	Contract  string              `json:"contract"`
	Functions map[string]Function `json:"functions"`
}

func Compile(src string) (*Program, error) {
	if len(src) > MaxSource || !utf8.ValidString(src) {
		return nil, fmt.Errorf("source exceeds %d bytes or is not UTF-8", MaxSource)
	}
	head, body, ok := strings.Cut(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	if !ok || strings.TrimSpace(head) != Header || !strings.HasPrefix(body, "contract ") {
		return nil, fmt.Errorf("expected logix 1 and contract Name on the next line")
	}
	files := token.NewFileSet()
	f, err := parser.ParseFile(files, "contract.logix", "package "+strings.TrimPrefix(body, "contract "), parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	if !identifier.MatchString(f.Name.Name) {
		return nil, fmt.Errorf("invalid contract name")
	}
	p := &Program{Version, f.Name.Name, map[string]Function{}}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Type.TypeParams != nil || fn.Type.Results != nil || fn.Body == nil || !identifier.MatchString(fn.Name.Name) {
			return nil, fmt.Errorf("expected a named function")
		}
		if _, exists := p.Functions[fn.Name.Name]; exists {
			return nil, fmt.Errorf("duplicate method %s", fn.Name.Name)
		}
		env := map[string]string{}
		var params []Param
		wire := 0
		for _, field := range fn.Type.Params.List {
			t, ok := field.Type.(*ast.Ident)
			if !ok || (t.Name != "int" && t.Name != "address") || len(field.Names) == 0 {
				return nil, fmt.Errorf("expected named int or address parameter")
			}
			for _, n := range field.Names {
				if env[n.Name] != "" || !identifier.MatchString(n.Name) {
					return nil, fmt.Errorf("duplicate or invalid parameter")
				}
				env[n.Name] = t.Name
				params = append(params, Param{n.Name, t.Name})
				wire++
				if t.Name == "address" {
					wire += 8
				}
			}
		}
		if wire > 64 {
			return nil, fmt.Errorf("arguments exceed 64 wire words")
		}
		code, err := compileBlock(fn.Body, env, 0)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", fn.Name.Name, err)
		}
		p.Functions[fn.Name.Name] = Function{params, code}
	}
	if len(p.Functions) == 0 || len(p.Functions) > 64 {
		return nil, fmt.Errorf("expected 1 to 64 functions")
	}
	return p, nil
}
func scope(env map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range env {
		out[k] = v
	}
	return out
}
func compileBlock(b *ast.BlockStmt, env map[string]string, depth int) ([]Statement, error) {
	if depth > 16 {
		return nil, fmt.Errorf("block nesting limit")
	}
	var out []Statement
	for _, n := range b.List {
		var s Statement
		var expr ast.Expr
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x.Tok != token.DEFINE || len(x.Lhs) != 1 || len(x.Rhs) != 1 {
				return nil, fmt.Errorf("use name := expression")
			}
			id, ok := x.Lhs[0].(*ast.Ident)
			if !ok || !identifier.MatchString(id.Name) || env[id.Name] != "" {
				return nil, fmt.Errorf("invalid or duplicate local")
			}
			s.Op, s.Name, expr = "let", id.Name, x.Rhs[0]
		case *ast.ExprStmt:
			s.Op, expr = "eval", x.X
		case *ast.ReturnStmt:
			if len(x.Results) > 1 {
				return nil, fmt.Errorf("return expects one int")
			}
			s.Op = "return"
			if len(x.Results) == 1 {
				expr = x.Results[0]
			} else {
				expr = &ast.BasicLit{Kind: token.INT, Value: "0"}
			}
		case *ast.IfStmt:
			if x.Init != nil {
				return nil, fmt.Errorf("if initializers are unsupported")
			}
			s.Op, expr = "if", x.Cond
			var err error
			s.Then, err = compileBlock(x.Body, scope(env), depth+1)
			if err != nil {
				return nil, err
			}
			if x.Else != nil {
				other, ok := x.Else.(*ast.BlockStmt)
				if !ok {
					return nil, fmt.Errorf("else requires a block")
				}
				s.Else, err = compileBlock(other, scope(env), depth+1)
				if err != nil {
					return nil, err
				}
			}
		default:
			return nil, fmt.Errorf("unsupported statement %T", n)
		}
		e, t, err := compileExpr(expr, env, 0)
		if err != nil {
			return nil, err
		}
		s.Expr = e
		if (s.Op == "if" || s.Op == "return") && t != "int" {
			return nil, fmt.Errorf("%s expects int", s.Op)
		}
		if s.Op == "let" {
			env[s.Name] = t
		}
		out = append(out, s)
	}
	return out, nil
}
func compileExpr(n ast.Expr, env map[string]string, depth int) (Expr, string, error) {
	bad := func(msg string) (Expr, string, error) { return Expr{}, "", fmt.Errorf("%s", msg) }
	if depth > 32 {
		return bad("expression nesting limit")
	}
	switch x := n.(type) {
	case *ast.ParenExpr:
		return compileExpr(x.X, env, depth+1)
	case *ast.Ident:
		t := env[x.Name]
		if t == "" {
			return bad("unknown variable " + x.Name)
		}
		return Expr{Op: "local", Text: x.Name}, t, nil
	case *ast.BasicLit:
		if x.Kind == token.INT {
			v, e := strconv.ParseInt(x.Value, 10, 64)
			if e != nil {
				return bad("expected decimal int64")
			}
			return Expr{Op: "int", Number: v}, "int", nil
		}
		if x.Kind == token.STRING {
			s, e := strconv.Unquote(x.Value)
			if e != nil || !identifier.MatchString(s) {
				return bad("expected quoted identifier")
			}
			return Expr{Op: "name", Text: s}, "name", nil
		}
	case *ast.BinaryExpr:
		op := x.Op.String()
		a, t, err := compileExpr(x.X, env, depth+1)
		if err != nil {
			return Expr{}, "", err
		}
		b, u, err := compileExpr(x.Y, env, depth+1)
		if err != nil {
			return Expr{}, "", err
		}
		if t != u || ((op != "==" && op != "!=") && t != "int") {
			return bad("incompatible operands")
		}
		switch op {
		case "+", "-", "*", "/", "%", "<", "<=", ">", ">=", "==", "!=":
			return Expr{Op: op, Args: []Expr{a, b}}, "int", nil
		}
	case *ast.CallExpr:
		id, ok := x.Fun.(*ast.Ident)
		if !ok || x.Ellipsis.IsValid() {
			return bad("expected builtin")
		}
		e := Expr{Op: id.Name}
		var ts []string
		for _, a := range x.Args {
			v, t, err := compileExpr(a, env, depth+1)
			if err != nil {
				return Expr{}, "", err
			}
			e.Args = append(e.Args, v)
			ts = append(ts, t)
		}
		exact := strings.Join(ts, ",")
		switch id.Name {
		case "caller", "owner", "self":
			if len(ts) == 0 {
				return e, "address", nil
			}
		case "require":
			if exact == "int" {
				return e, "int", nil
			}
		case "emit":
			if exact == "name,int" {
				return e, "int", nil
			}
		case "mulDiv":
			if exact == "int,int,int" {
				return e, "int", nil
			}
		case "get", "put", "getAddress", "putAddress":
			if len(ts) < 1 || len(ts) > 6 || ts[0] != "name" {
				break
			}
			keys := ts[1:]
			ret := "int"
			if strings.HasSuffix(id.Name, "Address") {
				ret = "address"
			}
			if strings.HasPrefix(id.Name, "put") {
				if len(keys) == 0 || keys[len(keys)-1] != ret {
					break
				}
				keys = keys[:len(keys)-1]
			}
			for _, t := range keys {
				if t != "int" && t != "address" {
					return bad("invalid storage key")
				}
			}
			return e, ret, nil
		case "call":
			if len(ts) >= 2 && len(ts) <= 66 && ts[0] == "address" && ts[1] == "name" {
				for _, t := range ts[2:] {
					if t == "name" {
						return bad("invalid call argument")
					}
				}
				return e, "int", nil
			}
		}
		return bad("unknown builtin or invalid arguments: " + id.Name)
	}
	return bad("unsupported expression")
}
