package main

import (
	"liveplatform/internal/shared"
	"liveplatform/internal/signaling"
)

func main() {
	mux := shared.NewMux("signaling")
	signaling.New().Register(mux)
	shared.ListenAndServe("signaling", mux)
}
