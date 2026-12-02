package main

import (
	"liveplatform/internal/billing"
	"liveplatform/internal/shared"
)

func main() {
	mux := shared.NewMux("billing")
	svc := billing.New()
	svc.Register(mux)
	// v3.38：机构请款失败的重试队列由 billing 侧驱动（持有机构协议的一方重试）。
	svc.StartCaptureSweeper()
	// v3.40：T+1 对账文件自动拉取（log 模式不启动，绝不伪造对账单）。
	svc.StartReconSweeper()
	shared.ListenAndServe("billing", mux)
}
