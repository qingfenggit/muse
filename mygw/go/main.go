package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/net/proxy"
)

// WebSocket 读超时时间 (略大于 CF 的默认断开时间)
const wsTimeout = 120 * time.Second

// --- 1. 配置结构 ---

type Config struct {
	Listen string   `json:"listen"`
	Users  UserConf `json:"users"`
	WSPath string   `json:"ws_path"`
}

type UserConf struct {
	VLESS  []string `json:"vless"`  // 允许的 UUID 列表
	Trojan []string `json:"trojan"` // 允许的 Trojan 密码列表
}

// 动态代理参数
type ProxyParams struct {
	Type string // "direct", "socks5", "http", "proxyip"
	Addr string
	User string
	Pass string
}

var (
	GlobalConfig Config
	// 启动时预计算的鉴权表：O(1) 查找且不泄露逐字节匹配进度
	vlessUsers  map[string]struct{}
	trojanUsers map[string]struct{}
	upgrader    = websocket.Upgrader{
		CheckOrigin:       func(r *http.Request) bool { return true },
		ReadBufferSize:    4096, // 优化缓冲区大小
		WriteBufferSize:   4096,
		EnableCompression: false, // 代理流量禁用压缩，节省 CPU 且降低被特征识别风险
	}
)

func loadConfig(path string) {
	file, err := os.Open(path)
	if err != nil {
		log.Fatalf("无法读取配置文件 %s: %v", path, err)
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&GlobalConfig); err != nil {
		log.Fatalf("配置文件解析失败: %v", err)
	}

	vlessUsers = make(map[string]struct{}, len(GlobalConfig.Users.VLESS))
	for _, u := range GlobalConfig.Users.VLESS {
		if len(u) != 36 { // 服务端按 8-4-4-4-12 hex 格式回查，配置不合规等于无效凭据
			log.Fatalf("配置错误: 无效的 VLESS UUID %q", sanitizeLog(u))
		}
		vlessUsers[strings.ToLower(u)] = struct{}{}
	}
	trojanUsers = make(map[string]struct{}, len(GlobalConfig.Users.Trojan))
	for _, p := range GlobalConfig.Users.Trojan {
		if p == "" { // 空密码会进鉴权表，等于开放后门
			log.Fatalf("配置错误: 存在空的 Trojan 密码")
		}
		sum := sha256.Sum224([]byte(p))
		trojanUsers[hex.EncodeToString(sum[:])] = struct{}{}
	}

	if GlobalConfig.Listen == "" { // http.Server 空 Addr 会静默绑定 :80
		log.Fatalf("配置错误: listen 不能为空")
	}

	log.Printf("配置已加载: 监听 %s, VLESS用户: %d, Trojan用户: %d",
		GlobalConfig.Listen, len(vlessUsers), len(trojanUsers))
}

func main() {
	configPath := "config.json"
	if len(os.Args) > 1 {
		configPath = os.Args[1]
	}
	loadConfig(configPath)

	if GlobalConfig.WSPath == "" {
		log.Printf("警告: 未配置 ws_path，任意路径均可发起 WebSocket 连接")
	}

	http.HandleFunc("/", mainHandler)

	// 不设 ReadTimeout/WriteTimeout 以免切断 WS 长连接；Header 超时防慢速连接占用资源
	srv := &http.Server{
		Addr:              GlobalConfig.Listen,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	log.Printf("服务启动中... %s (WebSocket路径: %s)", GlobalConfig.Listen, GlobalConfig.WSPath)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("服务退出: %v", err)
	}
}

// --- 2. HTTP/WebSocket 入口 ---

func mainHandler(w http.ResponseWriter, r *http.Request) {
	// 路径校验：WSPath 非空时做带边界的前缀匹配，防止 /wsfoo 之类绕过
	if !isPathAllowed(r.URL.Path) {
		http.Error(w, "Not Found", 404)
		return
	}

	// 解析 URL 中的代理参数
	proxyCfg := parseProxyParams(r)

	// WebSocket 升级
	if websocket.IsWebSocketUpgrade(r) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			log.Printf("WS升级失败: %v", sanitizeLog(err.Error()))
			return
		}
		handleConnection(conn, proxyCfg)
		return
	}

	w.Write([]byte("EdgeTunnel-Go Service Running. Please use WebSocket Transport."))
}

// 正确的签名如下：
func handleConnection(wsConn *websocket.Conn, proxyCfg ProxyParams) {
	stream := &WSConnAdapter{Conn: wsConn}
	defer stream.Close()

	// 预读取 1 字节以识别协议
	br := bufio.NewReader(stream)
	firstByte, err := br.Peek(1)
	if err != nil {
		return
	}

	// 协议判断: VLESS 版本号通常为 0; Trojan 开头是 Hex 字符 (> 0x20)
	if firstByte[0] == 0x00 {
		handleVLESS(br, stream, proxyCfg)
	} else {
		handleTrojan(br, stream, proxyCfg)
	}
}

// --- 3. VLESS 协议处理 ---

func handleVLESS(reader *bufio.Reader, writer io.Writer, proxyCfg ProxyParams) {
	// [Version 1][UUID 16][AddonsLen 1]
	headBuf := make([]byte, 1+16+1)
	if _, err := io.ReadFull(reader, headBuf); err != nil {
		return
	}

	// 校验 UUID
	requestUUID := fmt.Sprintf("%x-%x-%x-%x-%x",
		headBuf[1:5], headBuf[5:7], headBuf[7:9], headBuf[9:11], headBuf[11:17])

	if !isValidUser(requestUUID) {
		log.Printf("[VLESS] 鉴权失败: %s", requestUUID)
		return
	}

	// 跳过 Addons
	addonLen := int(headBuf[17])
	if addonLen > 0 {
		if _, err := io.ReadFull(reader, make([]byte, addonLen)); err != nil {
			return
		}
	}

	// [Cmd 1][Port 2][AddrType 1]
	cmdBuf := make([]byte, 4)
	if _, err := io.ReadFull(reader, cmdBuf); err != nil {
		return
	}

	cmd := cmdBuf[0]
	if cmd != 1 { // 仅支持 TCP (CMD=1)，UDP/MUX 转发会产生错误行为
		log.Printf("[VLESS] 不支持的命令: %d", cmd)
		return
	}
	port := binary.BigEndian.Uint16(cmdBuf[1:3])
	addrType := cmdBuf[3]

	// 解析地址
	host, err := readAddress(reader, addrType, "vless")
	if err != nil {
		log.Printf("[VLESS] 地址解析失败 (Type %d): %v", addrType, err)
		return
	}

	targetAddr := fmt.Sprintf("%s:%d", host, port)
	// log.Printf("[VLESS] 连接: %s", targetAddr) // 生产环境可注释掉以减少日志 I/O

	// 发送响应头 [Version 1][AddonsLen 1] (0x00 0x00)
	responseHeader := []byte{headBuf[0], 0}
	if _, err := writer.Write(responseHeader); err != nil {
		return
	}

	doForward(targetAddr, reader, writer, proxyCfg)
}

// --- 4. Trojan 协议处理 ---

func handleTrojan(reader *bufio.Reader, writer io.Writer, proxyCfg ProxyParams) {
	// 读取 Hash (56 bytes)
	hashBuf := make([]byte, 56)
	if _, err := io.ReadFull(reader, hashBuf); err != nil {
		return
	}

	// 读取 CRLF
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		return
	}

	// 鉴权
	if !isValidTrojanUser(string(hashBuf)) {
		log.Printf("[Trojan] 鉴权失败")
		return
	}

	// 读取 Cmd 和 Atyp
	cmdAndAtyp := make([]byte, 2)
	if _, err := io.ReadFull(reader, cmdAndAtyp); err != nil {
		return
	}
	cmd := cmdAndAtyp[0]
	if cmd != 1 { // 仅支持 CONNECT (0x01)
		log.Printf("[Trojan] 不支持的命令: %d", cmd)
		return
	}
	atyp := cmdAndAtyp[1]

	// 解析地址
	host, err := readAddress(reader, atyp, "trojan")
	if err != nil {
		log.Printf("[Trojan] 地址解析失败: %v", err)
		return
	}

	// 读取端口
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(reader, portBuf); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf)

	// 读取最后的 CRLF
	if _, err := io.ReadFull(reader, make([]byte, 2)); err != nil {
		return
	}

	targetAddr := fmt.Sprintf("%s:%d", host, port)

	doForward(targetAddr, reader, writer, proxyCfg)
}

// --- 5. 通用工具函数 ---

func readAddress(r io.Reader, addrType byte, protocol string) (string, error) {
	switch addrType {
	case 1: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(r, ip); err != nil {
			return "", err
		}
		return net.IP(ip).String(), nil
	case 2: // VLESS 域名
		if protocol == "vless" {
			return readDomain(r)
		}
	case 3: // VLESS IPv6 OR Trojan 域名
		if protocol == "trojan" {
			return readDomain(r)
		} else if protocol == "vless" {
			return readIPv6(r)
		}
	case 4: // Trojan IPv6
		if protocol == "trojan" {
			return readIPv6(r)
		}
	}
	return "", fmt.Errorf("未知地址类型: %d (协议: %s)", addrType, protocol)
}

func readDomain(r io.Reader) (string, error) {
	lenBuf := make([]byte, 1)
	if _, err := io.ReadFull(r, lenBuf); err != nil {
		return "", err
	}
	if lenBuf[0] == 0 {
		return "", fmt.Errorf("域名为空")
	}
	domain := make([]byte, lenBuf[0])
	if _, err := io.ReadFull(r, domain); err != nil {
		return "", err
	}
	for _, b := range domain {
		if b < 0x21 || b > 0x7E { // 拒绝控制字符等，防日志注入与异常目标
			return "", fmt.Errorf("域名包含非法字符")
		}
	}
	return string(domain), nil
}

func readIPv6(r io.Reader) (string, error) {
	ip := make([]byte, 16)
	if _, err := io.ReadFull(r, ip); err != nil {
		return "", err
	}
	return net.IP(ip).String(), nil
}

// 双向转发：支持 TCP 半关闭，任一端异常即全量回收资源
func doForward(target string, clientReader io.Reader, clientWriter io.Writer, cfg ProxyParams) {
	destConn, err := dialUpstream(target, cfg)
	if err != nil {
		log.Printf("上游连接失败: %v", sanitizeLog(err.Error()))
		return
	}
	defer destConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 启动针对 Cloudflare 的 WebSocket 心跳保活
	if wsAdapter, ok := clientWriter.(*WSConnAdapter); ok {
		go wsAdapter.KeepAlive(ctx)
	}

	var once sync.Once
	closeAll := func() {
		once.Do(func() {
			cancel()
			destConn.Close()
			if closer, ok := clientWriter.(io.Closer); ok {
				closer.Close()
			}
		})
	}

	// 客户端 -> 目标服务器
	go func() {
		_, err := io.Copy(destConn, clientReader)
		if err == nil {
			// 客户端数据发送完毕：对上游半关闭，保留下行通道等待响应
			if cw, ok := destConn.(interface{ CloseWrite() error }); ok {
				cw.CloseWrite()
				return // 由下行 goroutine 负责最终回收
			}
		}
		closeAll()
	}()

	// 目标服务器 -> 客户端
	go func() {
		io.Copy(clientWriter, destConn)
		closeAll()
	}()

	<-ctx.Done()
}

func dialUpstream(target string, cfg ProxyParams) (net.Conn, error) {
	timeout := 10 * time.Second
	switch cfg.Type {
	case "socks5":
		var auth *proxy.Auth
		if cfg.User != "" {
			auth = &proxy.Auth{User: cfg.User, Password: cfg.Pass}
		}
		forward := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		dialer, err := proxy.SOCKS5("tcp", cfg.Addr, auth, forward)
		if err != nil {
			return nil, err
		}
		return dialer.Dial("tcp", target)
	case "proxyip":
		_, port, _ := net.SplitHostPort(target)
		return net.DialTimeout("tcp", net.JoinHostPort(cfg.Addr, port), timeout)
	case "http":
		return dialHTTPConnect(target, cfg, timeout)
	default:
		return net.DialTimeout("tcp", target, timeout)
	}
}

// dialHTTPConnect 通过 HTTP CONNECT 建立隧道，完整解析并校验代理响应
func dialHTTPConnect(target string, cfg ProxyParams, timeout time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", cfg.Addr, timeout)
	if err != nil {
		return nil, err
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target
	if cfg.User != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(cfg.User + ":" + cfg.Pass))
		req += "\r\nProxy-Authorization: Basic " + cred
	}
	req += "\r\n\r\n"

	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte(req)); err != nil {
		c.Close()
		return nil, err
	}

	br := bufio.NewReader(c)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		c.Close()
		return nil, err
	}
	fields := strings.SplitN(statusLine, " ", 3)
	if len(fields) < 2 || !strings.HasPrefix(fields[1], "2") {
		c.Close()
		return nil, fmt.Errorf("http 代理拒绝 CONNECT: %s", sanitizeLog(strings.TrimSpace(statusLine)))
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			c.Close()
			return nil, err
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	c.SetDeadline(time.Time{})
	// 用 bufio 缓冲包装返回，避免把已读入缓冲的隧道数据丢弃
	return &connWithBuf{Conn: c, r: br}, nil
}

// connWithBuf 包装 CONNECT 响应解析后的连接
type connWithBuf struct {
	net.Conn
	r *bufio.Reader
}

func (c *connWithBuf) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *connWithBuf) CloseWrite() error {
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	return nil
}

// --- 6. 辅助逻辑与 WebSocket 适配器优化 ---

// 鉴权查表：预计算 map，O(1) 且不泄露匹配进度
func isValidUser(id string) bool {
	_, ok := vlessUsers[strings.ToLower(id)]
	return ok
}

func isValidTrojanUser(hash string) bool {
	_, ok := trojanUsers[strings.ToLower(hash)]
	return ok
}

func parseProxyParams(r *http.Request) ProxyParams {
	cfg := ProxyParams{Type: "direct"}
	path := r.URL.Path
	query := r.URL.Query()

	parseCreds := func(s string) (string, string, string) {
		if strings.Contains(s, "://") {
			u, err := url.Parse(s)
			if err != nil || u == nil {
				return s, "", ""
			}
			p, _ := u.User.Password()
			return u.Host, u.User.Username(), p
		}
		parts := strings.Split(s, "@")
		if len(parts) == 2 {
			creds := strings.Split(parts[0], ":")
			if len(creds) == 2 {
				return parts[1], creds[0], creds[1]
			}
		}
		return s, "", ""
	}

	if str := getParam(path, query, "socks5"); str != "" {
		cfg.Type = "socks5"
		cfg.Addr, cfg.User, cfg.Pass = parseCreds(str)
	} else if str := getParam(path, query, "proxyip"); str != "" {
		cfg.Type = "proxyip"
		cfg.Addr = str
	} else if str := getParam(path, query, "http"); str != "" {
		cfg.Type = "http"
		cfg.Addr, cfg.User, cfg.Pass = parseCreds(str)
	}
	return cfg
}

func getParam(path string, query url.Values, key string) string {
	if strings.Contains(path, "/"+key+"=") {
		parts := strings.Split(path, key+"=")
		if len(parts) > 1 {
			return strings.Split(parts[1], "/")[0]
		}
	}
	return query.Get(key)
}

// isPathAllowed 校验请求路径：WSPath 为空则放行，非空则要求带边界的前缀匹配
func isPathAllowed(p string) bool {
	if GlobalConfig.WSPath == "" {
		return true
	}
	if !strings.HasPrefix(p, GlobalConfig.WSPath) {
		return false
	}
	rest := p[len(GlobalConfig.WSPath):]
	return rest == "" || rest[0] == '/'
}

// sanitizeLog 移除控制字符，防止客户端可控数据伪造日志行
func sanitizeLog(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// --- 彻底重写的 WSConnAdapter ---

type WSConnAdapter struct {
	Conn  *websocket.Conn
	r     io.Reader
	wLock sync.Mutex // 保护 WebSocket 的并发写入
}

func (a *WSConnAdapter) Read(p []byte) (int, error) {
	for {
		if a.r == nil {
			a.Conn.SetReadDeadline(time.Now().Add(wsTimeout))
			// 收到对端的 Pong 时，刷新超时时间
			a.Conn.SetPongHandler(func(string) error {
				a.Conn.SetReadDeadline(time.Now().Add(wsTimeout))
				return nil
			})

			_, r, err := a.Conn.NextReader()
			if err != nil {
				return 0, err
			}
			a.r = r
		}
		n, err := a.r.Read(p)
		if err == io.EOF {
			a.r = nil
			continue // 循环读取下一条，防止栈溢出
		}
		return n, err
	}
}

func (a *WSConnAdapter) Write(p []byte) (int, error) {
	a.wLock.Lock()
	defer a.wLock.Unlock()

	a.Conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := a.Conn.WriteMessage(websocket.BinaryMessage, p)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (a *WSConnAdapter) Close() error {
	return a.Conn.Close()
}

// KeepAlive 定期发送 Ping 帧，防止 Cloudflare 等中间件切断空闲连接
func (a *WSConnAdapter) KeepAlive(ctx context.Context) {
	// CF 通常是 100 秒断开，我们每 45 秒发一次心跳确保万无一失
	ticker := time.NewTicker(45 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return // 主连接结束，退出保活协程
		case <-ticker.C:
			a.wLock.Lock()
			a.Conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			err := a.Conn.WriteMessage(websocket.PingMessage, nil)
			a.wLock.Unlock()
			if err != nil {
				return // 写入失败说明连接已断，退出
			}
		}
	}
}
