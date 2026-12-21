//go:build !windows

package main

type winTray struct{}

func startSystemTray(app *WailsApp) *winTray { return nil }
func (t *winTray) Notify(title, body string) {}
func (t *winTray) Close()                    {}
