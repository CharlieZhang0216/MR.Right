// Package version: 构建元信息的单一事实来源。
//
// 版本注入链(避免任何地方硬编码版本号):
//
//	VERSION 文件 ──(dev.sh 读取)──► -ldflags -X version.Version=… ──► 二进制
//	                                        │
//	                                        ├─► GET /api/version  ─► 前端动态渲染
//	                                        └─► 启动日志
//
// 未注入时(直接 go run)回退为 "dev", 前端显示 "dev" 而非错误的固定版本。
package version

// 由链接器注入; 默认 dev。
var (
	Version = "dev"
	Commit  = "unknown"
	BuiltAt = "unknown"
)

// String 返回人类可读的完整版本串(日志/关于页用)。
func String() string {
	if Commit == "unknown" || len(Commit) < 7 {
		return Version
	}
	short := Commit
	if len(short) > 7 {
		short = short[:7]
	}
	return Version + " (" + short + ")"
}
