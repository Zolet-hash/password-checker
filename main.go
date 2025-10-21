package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fatih/color"
	"golang.org/x/term"
)

// list of common weak passwords
var commonPasswords = []string{
	"123456", "password", "12345678", "qwerty", "abc123", "football",
	"letmein", "welcome", "admin", "monkey", "login", "iloveyou", "P@ssw0rd",
	"Pass@123", "Aa@123456", "Admin@123", "qwert123", "", "", "", "", "", "", "",
}

// json log structure
type AuditLog struct {
	Timestamp string  `json: "timestamp"`
	Password  string  `json: "password"`
	Strength  string  `json: "strength"`
	Score     int     `json: "score"`
	Entropy   float64 `json: "entropy_bits"`
	Tips      string  `json: "tips"`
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

// calculate entropy in bits per character
func calculateEntropy(password string) float64 {
	if len(password) == 0 {
		return 0
	}

	freq := make(map[rune]float64)
	for _, r := range password {
		freq[r]++
	}
	var entropy float64
	length := float64(len(password))

	for _, count := range freq {
		p := count / length
		entropy -= p * math.Log2(p)
	}
	return entropy * length //total bits of entropy
}

// evaluatePassword returns the strength category, score, and improvement tip
func evaluatePassword(password string) (string, int, float64, string) {
	score := 0
	tips := []string{}

	if len(password) >= 8 {
		score++
	} else {
		tips = append(tips, "make it at least 8 characters long")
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

	if matched, _ := regexp.MatchString(`[!@#\$%\^&\*\(\)_\+\-=\[\]\{\};:'",.<>/?\\|]`, password); matched {
		score++
	} else {
		tips = append(tips, "add special characters")
	}

	entropy := calculateEntropy(password)

	if checkDictionary(password) {
		return "WEAK (common password)", score, entropy, "avoid using common passwords"
	}

	switch {
	case score <= 2:
		return "WEAK", score, entropy, strings.Join(tips, ", ")
	case score == 3 || score == 4:
		return "MEDIUM", score, entropy, strings.Join(tips, ", ")
	default:
		return "STRONG", score, entropy, ""
	}
}

func saveAuditLog(log AuditLog) {
	dir := "logs"
	filePath := filepath.Join(dir, "password_Audit.json")

	//create dir if not exist
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		os.Mkdir(dir, 0755)
	}

	var logs []AuditLog

	//read existing log if file exists
	if data, err := os.ReadFile(filePath); err == nil && len(data) > 0 {
		_ = json.Unmarshal(data, &logs)
	}

	//eppend new entry
	logs = append(logs, log)

	//write back to file
	file, _ := json.MarshalIndent(logs, "", " ")
	os.WriteFile(filePath, file, 0644)

}

func main() {
	color.Cyan("🔐 Password Strength Checker")
	fmt.Println("------------------------------")
	fmt.Print("Enter password (input hidden): ")

	bytePassword, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		color.Red("❌ Error reading password input.")
		os.Exit(1)
	}

	password := strings.TrimSpace(string(bytePassword))
	if password == "" {
		color.Red("❌ No password entered.")
		os.Exit(1)
	}

	strength, score, entropy, tips := evaluatePassword(password)

	switch {
	case strings.Contains(strength, "WEAK"):
		color.Red("Password Strength: %s | Score: %d/5 | Entropy: %.2f bits", strength, score, entropy)
		color.Yellow("💡 Tip: %s", tips)
	case strength == "MEDIUM":
		color.Yellow("Password Strength: %s | Score: %d/5 | Entropy: %.2f bits", strength, score, entropy)
		color.Yellow("💡 Tip: %s", tips)
	default:
		color.Green("Password Strength: %s | Score: %d/5 ✅ | Entropy: %.2f bits", strength, score, entropy)
		color.Cyan("🎉 Excellent! Your password is very strong.")
	}

	// Save audit log
	saveAuditLog(AuditLog{
		Timestamp: time.Now().Format(time.RFC3339),
		Password:  strings.Repeat("*", len(password)), // hide actual password
		Strength:  strength,
		Score:     score,
		Entropy:   entropy,
		Tips:      tips,
	})

	color.Cyan("📝 Result saved to logs/password_audit.json")
}
