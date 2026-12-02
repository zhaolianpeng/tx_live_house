package main

import (
	"liveplatform/internal/shared"
	"liveplatform/internal/user"
)

func main() {
	mux := shared.NewMux("user")
	user.New().Register(mux)
	shared.ListenAndServe("user", mux)
}
