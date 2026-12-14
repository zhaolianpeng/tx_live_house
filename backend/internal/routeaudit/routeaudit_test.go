package routeaudit

// 路由鉴权审计（v3.71）。
//
// 背景：v3.70 的全量梳理查出三条越权，成因完全相同——某条对外路由的处理函数
// 里没有任何身份判断，而「有没有判断」只能靠人逐条读代码。本测试把这件事变成
// 机制：解析 backend/internal 下所有服务包的路由注册，逐条核对处理函数。
//
// 一条 /api/ 路由通过核对的条件（满足其一）：
//   1. 处理函数体（或它把 (w, r) 原样委托出去的本地函数，最多追 5 层）里调用了
//      统一闸门或读取了可信身份：shared.RequireAdmin / RequireLogin / IsAdmin /
//      IsInternal / Identity，以及包内以闸门命名惯例收口的函数（requireXxx）；
//   2. 路由落在某个带闸门的中间件前缀之下（admin 包用 shared.AdminOnly 整体
//      包住 /api/v1/admin/）；
//   3. 路由登记在 publicRoutes 里，并写明为什么可以对所有登录者 / 匿名开放。
//
// 诚实边界：这是语法层面的检查——它证明「处理函数显式处理了身份」，不能证明
// 判断逻辑本身正确；逻辑正确性由各包的行为测试覆盖。新增一条不碰身份的路由
// 而又没有登记理由时，本测试失败，这正是它要拦的情况。

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// guardMarkers 是「处理函数显式处理了身份」的信号。
var guardMarkers = map[string]bool{
	"RequireAdmin":      true,
	"AdminOnly":         true,
	"RequireLogin":      true,
	"IsAdmin":           true,
	"IsInternal":        true,
	"Identity":          true,
	"requireAdmin":      true,
	"requireAdminView":  true,
	"requireRole":       true,
	"requireRoomAccess": true,
}

// publicRoutes：按设计不需要处理函数再做判断的对外路由，值是理由。
// 键为 "METHOD /path"；注册时没写方法的用 "/path"。
// 登记必须逐条写——不用前缀通配，否则以后新加的、本该要求登录的同前缀路由
// 会被悄悄放行。
var publicRoutes = map[string]string{
	// 匿名认证入口：与网关 publicPath 一致。调用方此刻没有登录态，身份由
	// 口令 / 短信验证码 / 恢复码 / 通行密钥断言等自证，各自的失败路径有单测。
	"POST /api/v1/auth/register":                   anonymousAuth,
	"POST /api/v1/auth/login":                      anonymousAuth,
	"POST /api/v1/auth/password-reset/request":     anonymousAuth,
	"POST /api/v1/auth/password-reset/confirm":     anonymousAuth,
	"POST /api/v1/auth/mfa/verify":                 anonymousAuth,
	"POST /api/v1/auth/mfa/recovery-request":       anonymousAuth,
	"POST /api/v1/auth/mfa/recovery-confirm":       anonymousAuth,
	"POST /api/v1/auth/guard/unlock/request":       anonymousAuth,
	"POST /api/v1/auth/guard/unlock/confirm":       anonymousAuth,
	"POST /api/v1/auth/emergency/freeze":           anonymousAuth,
	"POST /api/v1/auth/emergency/unfreeze/request": anonymousAuth,
	"POST /api/v1/auth/emergency/unfreeze/confirm": anonymousAuth,
	"POST /api/v1/auth/webauthn/login/begin":       anonymousAuth,
	"POST /api/v1/auth/webauthn/login/finish":      anonymousAuth,
	"POST /api/v1/auth/account-close/code":         anonymousAuth,
	"POST /api/v1/auth/account-close/cancel":       anonymousAuth,

	// 只读目录与说明文档：与网关 publicPath 一致，匿名公开。
	"GET /api/v1/categories":               "服务类目字典，匿名公开",
	"GET /api/v1/compliance":               "合规说明（只读文档），匿名公开",
	"GET /api/v1/providers":                "服务者目录（仅审核通过者），匿名公开",
	"GET /api/v1/providers/{id}":           "服务者主页（含公开展示的资质证明），匿名公开",
	"GET /api/v1/reviews":                  "评价列表（仅 approved），匿名公开",
	"GET /api/v1/providers/{id}/portfolio": "服务者公开作品集（仅审核通过者），匿名公开",
	"GET /api/v1/consents/policy":          "知情同意书条款文本，登录后可读",

	// 公开口径的聚合数据：不含个人数据，登录后可读。
	"GET /api/v1/payments/capability":  "支付能力开关（是否可即时匹配、支付通道名），登录后可读",
	"GET /api/v1/coins/providers/{id}": "服务者主页的连线人次 / 消费金币榜（不含收入），登录后可读",
	"GET /api/v1/broadcasts/{id}":      "开播场次卡片，字段与 listBroadcasts 公开口径一致；房间内容另由 requireRoomAccess 保护",
}

const anonymousAuth = "匿名认证入口，与网关 publicPath 一致；身份由口令 / 短信码 / 恢复码 / 通行密钥断言自证"

// dynamicRoutes：路由模式不是字面量、无法静态核对的注册，值是理由。
var dynamicRoutes = map[string]string{
	"gateway": "网关是单条兜底路由 + 路由表转发，登录与角色由 publicPath / 角色闸门统一执行",
}

const internalDir = ".."

type route struct {
	method, pattern string
	handler         ast.Expr
	pos             token.Position
	dynamic         string // 非字面量模式的可读形式
}

type prefixGuard struct {
	prefix string
	guard  string
	pos    token.Position
}

type pkg struct {
	name         string
	funcs        map[string]*ast.FuncDecl   // 处理函数形态的函数，按名字索引
	helpers      map[string][]*ast.FuncDecl // 包内全部带函数体的函数，按名字归组
	routes       []route
	prefixGuards []prefixGuard
}

func exprString(e ast.Expr) string {
	var b strings.Builder
	_ = printer.Fprint(&b, token.NewFileSet(), e)
	return b.String()
}

// calleeName 取调用表达式的函数名（s.foo / pkg.foo / foo 都返回 foo）。
func calleeName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.SelectorExpr:
		return f.Sel.Name
	case *ast.Ident:
		return f.Name
	}
	return ""
}

func calleePackage(c *ast.CallExpr) string {
	if s, ok := c.Fun.(*ast.SelectorExpr); ok {
		if id, ok := s.X.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

func handlerLike(fn *ast.FuncDecl) bool {
	names, isW, isR := paramRoles(fn)
	_ = names
	w, r := false, false
	for i := range isW {
		w = w || isW[i]
		r = r || isR[i]
	}
	return w && r
}

// paramRoles 展平形参：返回每个位置的形参名，以及它是否是 ResponseWriter / *Request。
func paramRoles(f *ast.FuncDecl) (names []string, isW, isR []bool) {
	for _, field := range f.Type.Params.List {
		typ := exprString(field.Type)
		w := strings.Contains(typ, "ResponseWriter")
		rq := strings.HasSuffix(typ, "http.Request")
		if len(field.Names) == 0 {
			names = append(names, "")
			isW = append(isW, w)
			isR = append(isR, rq)
			continue
		}
		for _, n := range field.Names {
			names = append(names, n.Name)
			isW = append(isW, w)
			isR = append(isR, rq)
		}
	}
	return names, isW, isR
}

// passesWR 判断调用是否把本函数的 w / r 形参原样传给了被调函数的对应位置。
func passesWR(c *ast.CallExpr, callee *ast.FuncDecl, wName, rName string) bool {
	if callee == nil || wName == "" || rName == "" {
		return false
	}
	names, isW, isR := paramRoles(callee)
	for i, arg := range c.Args {
		if i >= len(names) {
			break
		}
		id, ok := arg.(*ast.Ident)
		if !ok {
			continue
		}
		if (isW[i] && id.Name == wName) || (isR[i] && id.Name == rName) {
			return true
		}
	}
	return false
}

func (p *pkg) guarded(e ast.Expr, depth int, seen map[string]bool) bool {
	if depth > 5 || e == nil {
		return false
	}
	switch h := e.(type) {
	case *ast.ParenExpr:
		return p.guarded(h.X, depth, seen)
	case *ast.CallExpr:
		// 形如 shared.AdminOnly(inner)、withMiddleware(h)：包装器本身是闸门，
		// 或被包装的处理函数受保护，都算。
		if guardMarkers[calleeName(h)] {
			return true
		}
		for _, arg := range h.Args {
			if p.guarded(arg, depth+1, seen) {
				return true
			}
		}
	case *ast.FuncLit:
		return p.bodyGuarded(h.Body, h.Type.Params, "", depth, seen)
	case *ast.SelectorExpr:
		if guardMarkers[h.Sel.Name] && calleePkgIsShared(h) {
			return true
		}
		return p.funcGuarded(h.Sel.Name, depth, seen)
	case *ast.Ident:
		if guardMarkers[h.Name] {
			return true
		}
		return p.funcGuarded(h.Name, depth, seen)
	}
	return false
}

func calleePkgIsShared(s *ast.SelectorExpr) bool {
	id, ok := s.X.(*ast.Ident)
	return ok && id.Name == "shared"
}

func (p *pkg) funcGuarded(name string, depth int, seen map[string]bool) bool {
	fn := p.funcs[name]
	if fn == nil || fn.Body == nil {
		return false
	}
	if seen[name] {
		return false
	}
	seen[name] = true
	return p.bodyGuarded(fn.Body, fn.Type.Params, name, depth+1, seen)
}

func (p *pkg) bodyGuarded(body *ast.BlockStmt, params *ast.FieldList, owner string, depth int, seen map[string]bool) bool {
	if body == nil || depth > 5 {
		return false
	}
	wName, rName := "", ""
	names, isW, isR := paramRoles(&ast.FuncDecl{Type: &ast.FuncType{Params: params}})
	for i, n := range names {
		if isW[i] {
			wName = n
		}
		if isR[i] {
			rName = n
		}
	}
	guarded := false
	ast.Inspect(body, func(n ast.Node) bool {
		if guarded {
			return false
		}
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		name := calleeName(c)
		if isMarkerCall(c) {
			guarded = true
			return false
		}
		// 把 (w, r) 原样委托给包内另一个处理函数：沿委托链继续找。
		if passesWR(c, p.funcs[name], wName, rName) && p.funcGuarded(name, depth, seen) {
			guarded = true
			return false
		}
		// 只把 r 交给包内辅助函数（如 billing 的 settlementScope）：辅助函数读取身份即算。
		if p.calleeReadsIdentity(c, rName) {
			guarded = true
			return false
		}
		return true
	})
	_ = owner
	return guarded
}

// isMarkerCall 判断一次调用是否是闸门或可信身份读取：必须是 shared 包的统一
// 实现，或包内按惯例命名的闸门函数（requireXxx / isXxx）。
func isMarkerCall(c *ast.CallExpr) bool {
	name := calleeName(c)
	return guardMarkers[name] && (calleePackage(c) == "shared" || strings.HasPrefix(name, "require") || strings.HasPrefix(name, "is"))
}

// calleeReadsIdentity 判断调用是否把请求交给了包内某个会读取可信身份的辅助函数。
func (p *pkg) calleeReadsIdentity(c *ast.CallExpr, rName string) bool {
	if rName == "" {
		return false
	}
	passesR := false
	for _, a := range c.Args {
		if id, ok := a.(*ast.Ident); ok && id.Name == rName {
			passesR = true
		}
	}
	if !passesR {
		return false
	}
	for _, fn := range p.helpers[calleeName(c)] {
		if fn.Body != nil && bodyHasMarker(fn.Body) {
			return true
		}
	}
	return false
}

// bodyHasMarker 只看函数体里有没有直接调用闸门 / 读取可信身份。
func bodyHasMarker(body *ast.BlockStmt) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if ok && isMarkerCall(c) {
			found = true
		}
		return !found
	})
	return found
}

func loadPkg(dir string) (*pkg, error) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	p := &pkg{name: filepath.Base(dir), funcs: map[string]*ast.FuncDecl{}, helpers: map[string][]*ast.FuncDecl{}}
	var files []*ast.File
	for _, e := range entries {
		// 外置盘上会有 macOS 的 ._* 元数据文件，不是源码。
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	for _, f := range files {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || !handlerLike(fn) {
				continue
			}
			// 只索引处理函数形态（形参含 ResponseWriter 与 *http.Request）的函数：
			// 同一个包里可能有同名方法（如 signaling 的 (s *Service).peers 与
			// (h *hub).peers），按名字一律索引会让非处理函数覆盖真正的处理函数。
			p.funcs[fn.Name.Name] = fn
		}
		for _, d := range f.Decls {
			// 包内全部带函数体的函数（含只收 r 的辅助函数），按名字归组。
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil {
				p.helpers[fn.Name.Name] = append(p.helpers[fn.Name.Name], fn)
			}
		}
	}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			c, ok := n.(*ast.CallExpr)
			if !ok || len(c.Args) == 0 {
				return true
			}
			sel, ok := c.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
				return true
			}
			pos := fset.Position(c.Pos())
			lit, ok := c.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				if sel.Sel.Name == "HandleFunc" {
					p.routes = append(p.routes, route{dynamic: exprString(c.Args[0]), pos: pos})
				}
				return true
			}
			pattern, _ := strconv.Unquote(lit.Value)
			if sel.Sel.Name == "Handle" {
				var handler ast.Expr
				if len(c.Args) > 1 {
					handler = c.Args[1]
				}
				// 模式以 / 结尾且不含方法前缀 → 是给一段前缀整体套中间件。
				if strings.HasSuffix(pattern, "/") && !strings.Contains(pattern, " ") {
					if p.guarded(handler, 0, map[string]bool{}) {
						p.prefixGuards = append(p.prefixGuards, prefixGuard{prefix: pattern, guard: exprString(handler), pos: pos})
					}
					return true
				}
				if strings.HasPrefix(pattern, "/api/") {
					method, path := splitPattern(pattern)
					p.routes = append(p.routes, route{method: method, pattern: path, handler: handler, pos: pos})
				}
				return true
			}
			method, path := splitPattern(pattern)
			if !strings.HasPrefix(path, "/api/") {
				return true
			}
			p.routes = append(p.routes, route{method: method, pattern: path, handler: c.Args[1], pos: pos})
			return true
		})
	}
	return p, nil
}

func splitPattern(pattern string) (method, path string) {
	if i := strings.IndexByte(pattern, ' '); i >= 0 {
		return pattern[:i], pattern[i+1:]
	}
	return "", pattern
}

func TestEveryAPIRouteHandlesIdentity(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join(internalDir, "*"))
	if err != nil {
		t.Fatal(err)
	}
	var problems []string
	audited := 0
	for _, dir := range dirs {
		if strings.HasPrefix(filepath.Base(dir), ".") || filepath.Base(dir) == "routeaudit" {
			continue
		}
		p, err := loadPkg(dir)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		for _, r := range p.routes {
			if r.dynamic != "" {
				key := p.name
				reason, ok := dynamicRoutes[key]
				if !ok {
					problems = append(problems, fmt.Sprintf("%s: 动态路由模式未核对 %s（%s）；如确属设计请登记 dynamicRoutes 并写明理由",
						r.pos, r.dynamic, key))
				} else {
					_ = reason
				}
				continue
			}
			audited++
			if p.guarded(r.handler, 0, map[string]bool{}) {
				continue
			}
			if p.coveredByPrefix(r.pattern) {
				continue
			}
			key := r.method + " " + r.pattern
			if r.method == "" {
				key = r.pattern
			}
			if _, ok := publicRoutes[key]; ok {
				continue
			}
			if _, ok := publicRoutes[r.pattern]; ok {
				continue
			}
			problems = append(problems, fmt.Sprintf("%s: %s 的处理函数 %s 没有处理身份——请调用 shared.RequireAdmin / RequireLogin 等统一闸门，或在 publicRoutes 登记并写明理由",
				r.pos, strings.TrimSpace(key), exprString(r.handler)))
		}
	}
	if audited < 100 {
		t.Fatalf("只核对到 %d 条 /api/ 路由，解析可能不完整", audited)
	}
	t.Logf("已核对 %d 条 /api/ 路由", audited)
	if len(problems) > 0 {
		sort.Strings(problems)
		t.Fatalf("发现 %d 条未处理身份的对外路由：\n%s", len(problems), strings.Join(problems, "\n"))
	}
}

var (
	// ownershipCmp：形如 x.UserID != uid 的归属比较。
	ownershipCmp = regexp.MustCompile(`\.(UserID|ProviderUserID|ReporterID|OwnerID)\s*!=\s*uid\b`)
	// ownershipCodes：归属校验失败仅允许的状态码。
	ownershipCodes = map[string]bool{"http.StatusForbidden": true, "http.StatusNotFound": true}
	// ownershipExemptions：带理由的例外，键为「包名 + 制表符 + 判断条件原文」。
	ownershipExemptions = map[string]string{
		`user	!ok || ch.Kind != "register" || ch.UserID != uid`: "通行密钥注册质询：拿别人的质询来等于认证失败，与质询失效同为 401（认证协议步骤，不是资源访问）",
	}
)

// 归属校验失败的状态码只能是 403 或 404，不允许出现第三种（v3.71 在 billing 的
// 模拟直付口查到过 400——那意味着「请求写错了」，会把调用方引向排查参数）。
//
// 诚实边界：403（说明「无权」，约 35 处）与 404（不泄露对象是否存在，约 15 处）
// 两种口径在仓库里并存，且都各有测试断言；是否收敛为一种是产品决定，本测试
// 只负责拦住第三种状态码。
func TestOwnershipFailuresUseOnly403Or404(t *testing.T) {
	dirs, _ := filepath.Glob(filepath.Join(internalDir, "*"))
	var problems []string
	checked := 0
	byCode := map[string]int{}
	for _, dir := range dirs {
		if strings.HasPrefix(filepath.Base(dir), ".") || filepath.Base(dir) == "routeaudit" {
			continue
		}
		p, err := loadPkg(dir)
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			ast.Inspect(f, func(n ast.Node) bool {
				ifStmt, ok := n.(*ast.IfStmt)
				if !ok {
					return true
				}
				cond := exprString(ifStmt.Cond)
				if !ownershipCmp.MatchString(cond) {
					return true
				}
				checked++
				got := firstFailStatus(ifStmt.Body)
				if got == "(无 shared.Fail)" {
					// 分支里不写响应：列表过滤闭包、返回 (值, 原因) 的辅助函数等，
					// 状态码由调用方决定，不在此核对。
					checked--
					return true
				}
				if reason, ok := ownershipExemptions[filepath.Base(dir)+"\t"+cond]; ok {
					t.Logf("例外（%s）：%s %s", reason, fset.Position(ifStmt.Pos()), cond)
					return true
				}
				byCode[got]++
				if !ownershipCodes[got] {
					problems = append(problems, fmt.Sprintf("%s: 归属判断「%s」应返回 403 或 404，实际 %s",
						fset.Position(ifStmt.Pos()), cond, got))
				}
				return true
			})
		}
		_ = p
	}
	if checked < 30 {
		t.Fatalf("只核对到 %d 处归属判断，解析可能不完整", checked)
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		t.Fatalf("发现 %d 处归属校验状态码不符合约定：\n%s", len(problems), strings.Join(problems, "\n"))
	}
	t.Logf("已核对 %d 处归属判断：403 %d 处 / 404 %d 处",
		checked, byCode["http.StatusForbidden"], byCode["http.StatusNotFound"])
}

// firstFailStatus 取分支体里第一个 shared.Fail 调用使用的状态码表达式。
func firstFailStatus(body *ast.BlockStmt) string {
	got := "(无 shared.Fail)"
	ast.Inspect(body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if got != "(无 shared.Fail)" {
			return false
		}
		if calleePackage(c) == "shared" && calleeName(c) == "Fail" && len(c.Args) > 2 {
			got = exprString(c.Args[2])
			return false
		}
		return true
	})
	return got
}

func (p *pkg) coveredByPrefix(path string) bool {
	for _, g := range p.prefixGuards {
		if strings.HasPrefix(path, g.prefix) {
			return true
		}
	}
	return false
}

// 管理端前缀守卫必须真实存在：admin 包的每条 /api/v1/admin/* 都只靠它保护。
func TestAdminPrefixGuardExists(t *testing.T) {
	p, err := loadPkg(filepath.Join(internalDir, "admin"))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range p.prefixGuards {
		if g.prefix == "/api/v1/admin/" && strings.Contains(g.guard, "AdminOnly") {
			found = true
		}
	}
	if !found {
		t.Fatal("admin 包必须用 shared.AdminOnly 整体包住 /api/v1/admin/ 前缀")
	}
}

// 登记项不能失效：公开清单里的路由必须仍然存在，避免清单悄悄积压。
func TestPublicRoutesStillExist(t *testing.T) {
	dirs, _ := filepath.Glob(filepath.Join(internalDir, "*"))
	existing := map[string]bool{}
	for _, dir := range dirs {
		if strings.HasPrefix(filepath.Base(dir), ".") || filepath.Base(dir) == "routeaudit" {
			continue
		}
		p, err := loadPkg(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range p.routes {
			if r.dynamic != "" {
				continue
			}
			existing[r.pattern] = true
			existing[r.method+" "+r.pattern] = true
		}
	}
	var stale []string
	for key := range publicRoutes {
		if !existing[key] {
			stale = append(stale, key)
		}
	}
	if len(stale) > 0 {
		t.Fatalf("publicRoutes 里的路由已不存在，请删除登记项：%s", strings.Join(stale, ", "))
	}
}
