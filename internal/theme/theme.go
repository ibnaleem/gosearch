package theme

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ibnaleem/gosearch/internal/sanitize"
)

type Theme struct {
	Reset  string
	Red    string
	Green  string
	Yellow string
	Cyan   string
}

var LightTheme = Theme{
	Reset:  "\033[0m",
	Red:    "\033[31m",
	Green:  "\033[32m",
	Yellow: "\033[33m",
	Cyan:   "\033[36m",
}

var DarkTheme = Theme{
	Reset:  "\033[0m",
	Red:    "\033[91m",
	Green:  "\033[92m",
	Yellow: "\033[93m",
	Cyan:   "\033[96m",
}

var CurrentTheme = DarkTheme

func init() {
	CurrentTheme = detectTheme()
}

type Color string

func (c Color) String() string {
	return string(c)
}

func (c Color) Fprint(w io.Writer) {
	fmt.Fprint(w, c)
}

func (c Color) Fprintln(w io.Writer) {
	fmt.Fprintln(w, c)
}

func detectTheme() Theme {
	colorfgbg := os.Getenv("COLORFGBG")
	if strings.Contains(colorfgbg, ";0") {
		return DarkTheme
	} else if strings.Contains(colorfgbg, ";15") {
		return LightTheme
	}
	return DarkTheme
}

func Text(s string, colorCode string) Color {
	return Color(colorCode + sanitize.EscapeControl(s) + CurrentTheme.Reset)
}

func Red(args ...interface{}) Color {
	return Text(fmt.Sprint(args...), CurrentTheme.Red)
}

func Green(args ...interface{}) Color {
	return Text(fmt.Sprint(args...), CurrentTheme.Green)
}

func Yellow(args ...interface{}) Color {
	return Text(fmt.Sprint(args...), CurrentTheme.Yellow)
}

func Cyan(args ...interface{}) Color {
	return Text(fmt.Sprint(args...), CurrentTheme.Cyan)
}

func Redf(format string, args ...interface{}) Color {
	return Text(fmt.Sprintf(format, args...), CurrentTheme.Red)
}

func Greenf(format string, args ...interface{}) Color {
	return Text(fmt.Sprintf(format, args...), CurrentTheme.Green)
}

func Yellowf(format string, args ...interface{}) Color {
	return Text(fmt.Sprintf(format, args...), CurrentTheme.Yellow)
}

func Cyanf(format string, args ...interface{}) Color {
	return Text(fmt.Sprintf(format, args...), CurrentTheme.Cyan)
}
