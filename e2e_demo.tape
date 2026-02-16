Output e2e_demo.gif
Output e2e_demo.mp4

Set Shell "bash"
Set FontSize 14
Set Width 1400
Set Height 900
Set Theme "Catppuccin Mocha"
Set Padding 20
Set TypingSpeed 40ms

Type "# Gatekeeper E2E Pentest & Simulation Suite"
Enter
Sleep 1s

Type "# Run all E2E tests against a realistic vulnerable workspace"
Enter
Sleep 500ms

Type "go test -v -run TestE2E ./api/cmd/gatekeeper-unified/ -count=1"
Enter
Sleep 15s

Type ""
Sleep 3s
