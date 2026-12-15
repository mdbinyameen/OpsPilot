Output docs/demo.gif

Set FontSize 15
Set Width 1100
Set Height 650
Set Theme "Catppuccin Mocha"
Set Padding 20
Set TypingSpeed 45ms

Type "# Build the deliberately vulnerable sandbox"
Enter
Sleep 500ms
Type "docker build -t opspilot-vulnerable-demo examples/vulnerable-app"
Enter
Sleep 2.5s

Type "# Scan the source fixture for obvious classical crypto patterns"
Enter
Sleep 500ms
Type "go run ./pqcheck ./examples/vulnerable-app --format markdown"
Enter
Sleep 4s

Type "# Push verified findings into an explicitly configured OpsPilot instance"
Enter
Sleep 500ms
Type "go run ./pqcheck ./examples/vulnerable-app --push http://127.0.0.1:8000 --asset-id checkout-api --format json"
Enter
Sleep 3.5s
