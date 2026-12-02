package main

import (
	"liveplatform/internal/risk"
	"liveplatform/internal/shared"
)

func main() {
	mux := shared.NewMux("risk")
	risk.New().Register(mux)
	shared.ListenAndServe("risk", mux)
}
