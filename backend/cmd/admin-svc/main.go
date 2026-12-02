package main

import (
	"liveplatform/internal/admin"
	"liveplatform/internal/shared"
)

func main() {
	mux := shared.NewMux("admin")
	admin.New().Register(mux)
	shared.ListenAndServe("admin", mux)
}
