package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/fatih/color"
	"golang.org/x/term"
)

// list of common weak passwords
var commonPasswords = []string{
	"123456", "password", "12345678", "qwerty", "abc123", "football",
	"letmein", "welcome", "admin", "monkey", "login", "iloveyou", "P@ssw0rd",
	"Pass@123", "Aa@123456", "Admin@123", "qwert123", "", "", "", "", "", "", "",
}

// checks if password is a known weak password
func checkDictionary(password string) bool {
	//password = strings.ToLower(password)
	for _, common := range commonPasswords {
		if password == common {
			return true
		}
	}
	return false
}

func evaluatePassword(password string) (string, int, string) {
	score := 0
	tips := []string{}

	if len(password) >= 8 {
		score++
	} else {
		tips = append(tips, "Make it atleast 8 characters long")
	}
	if matched, _ := regexp.MatchString(`[A-Z]`, password); matched {
		score++
	} else {
		tips = append(tips, "add uppercase letters")
	}
	if matched, _ := regexp.MatchString(`[a-z]`, password); matched {
		score++
	} else {
		tips = append(tips, "add lowercase letters")
	}
	if matched, _ := regexp.MatchString(`[0-9]`, password); matched {
		score++
	} else {
		tips = append(tips, "add numbers")
	}
	if matched, _ := regexp.MatchString(`[!@#\$%\^&\*\(\)_\+\-=\[\]\{\};:'",.<>/?\\]`, password); matched {
		score++
	} else {
		tips = append(tips, "add special characters")
	}

	//check dictionary weakness
	if checkDictionary(password) {
		return "WEAK ❌ (common password)", score, "avoid using common passwords"
	}

	//determine strength
	switch {
	case score <= 2:
		return "WEAK ❌", score, strings.Join(tips, ", ")
	case score == 3 || score == 4:
		return "MEDIUM ⚠️", score, strings.Join(tips, ", ")
	default:
		return "STRONG ✅", score, strings.Join(tips, ", ")

	}

}

func main() {
	// Prompt the user
	color.Cyan("🔐 Password Strength Checker")
	fmt.Println("----------------------------")
	fmt.Print("Enter Password to check: ")

	//hide input while typing
	bytePassword, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()

	if err != nil {
		color.Red("❌ Error reading password input")
		os.Exit(1)
	}

	password := strings.TrimSpace(string(bytePassword))
	if password == "" {
		color.Red("❌ No password entered.")
		os.Exit(1)
	}

	//evaluate
	strength, score, tips := evaluatePassword(password)
	//output result in colors
	switch {
	case strings.Contains(strength, "WEAK"):
		color.Red("Password strength: %s | score: %d/5", strength, score)
		color.Yellow("💡 Tip: %s", tips)
	case strength == "MEDIUM":
		color.Yellow("Password strength: %s | score: %d/5", strength, score)
		color.Yellow("💡 Tip: %s", tips)
	default:
		color.Green("Password strength: %s | Score: %d/5", strength, score)
		color.Cyan("🎉 Excellent! Your password is very strong.")
	}
}
