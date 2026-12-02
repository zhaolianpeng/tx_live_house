package main

import (
	"liveplatform/internal/notify"
	"liveplatform/internal/shared"
)

func main() {
	mux := shared.NewMux("notify")
	notify.New().Register(mux)
	shared.ListenAndServe("notify", mux)
}
