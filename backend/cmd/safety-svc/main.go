package main

import (
	"liveplatform/internal/safety"
	"liveplatform/internal/shared"
)

func main() {
	mux := shared.NewMux("safety")
	safety.New().Register(mux)
	shared.ListenAndServe("safety", mux)
}
