package main

import (
	"liveplatform/internal/provider"
	"liveplatform/internal/shared"
)

func main() {
	mux := shared.NewMux("provider")
	provider.New().Register(mux)
	shared.ListenAndServe("provider", mux)
}
