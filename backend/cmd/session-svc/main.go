package main

import (
	"liveplatform/internal/session"
	"liveplatform/internal/shared"
)

func main() {
	mux := shared.NewMux("session")
	svc := session.New()
	svc.Register(mux)
	// 定时补偿：未接呼叫 / 爽约预约 / 已结束会话的呼叫收尾，不依赖用户是否再次发起请求。
	svc.StartSweeper()
	// v3.42：幂等键定期归档（session 是幂等键唯一接入方）。
	svc.StartIdemArchiver()
	shared.ListenAndServe("session", mux)
}
