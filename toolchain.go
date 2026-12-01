package main

import (
  "errors"
  "fmt"
  "net/http"
  "os"
  "os/exec"
  "path/filepath"
  "regexp"
  "strings"
)

// --- Go 工具链与依赖自动更新 ---
func updateToolchain() error {
  modules := []string{
    "github.com/maxmind/mmdbwriter",
    "github.com/oschwald/geoip2-golang/v2",
    "github.com/oschwald/maxminddb-golang/v2",
    "go4.org/netipx",
  }
  activeGo := runtimeVersion()
  oldVersions := make(map[string]string, len(modules))
  for _, module := range modules {
    oldVersions[module] = moduleVersion(module)
  }

  if version := os.Getenv("GO_VERSION"); version != "" {
    if err := runCommand("go", "mod", "edit", "-go="+version); err != nil {
      return err
    }
  }

  var report strings.Builder
  fmt.Fprintln(&report, "### Go dependencies")
  oldMod, _ := os.ReadFile("go.mod")
  oldSum, _ := os.ReadFile("go.sum")
  var updateErr error
  if err := runCommand("go", "get", "-u", "all"); err != nil {
    updateErr = fmt.Errorf("update: %w", err)
  } else if err := runCommand("go", "mod", "tidy"); err != nil {
    updateErr = fmt.Errorf("tidy: %w", err)
  } else if err := runCommand("go", "test", "./..."); err != nil {
    updateErr = fmt.Errorf("tests: %w", err)
  }
  if updateErr != nil {
    restoreModuleFiles(oldMod, oldSum)
    fmt.Fprintf(&report, "- Status: failed; previous dependency files restored\n- Reason: %v\n", updateErr)
    if err := runCommand("go", "mod", "tidy"); err != nil {
      return err
    }
    if err := runCommand("go", "test", "./..."); err != nil {
      return err
    }
  } else {
    fmt.Fprintln(&report, "- Status: update check and tests passed")
  }

  fmt.Fprintln(&report, "\n| Module | Previous | Current | Result |")
  fmt.Fprintln(&report, "|---|---|---|---|")
  updatedModules := 0
  for _, module := range modules {
    current := moduleVersion(module)
    status := "unchanged"
    if oldVersions[module] != current {
      status = "updated"
      updatedModules++
    }
    fmt.Fprintf(&report, "| %s | %s | %s | %s |\n", module, oldVersions[module], current, status)
  }
  if updatedModules == 0 {
    fmt.Fprintln(&report, "\n- Dependency result: no version changes")
  } else {
    fmt.Fprintf(&report, "\n- Dependency result: %d module(s) updated\n", updatedModules)
  }

  if err := updateActionReferences(&report); err != nil {
    fmt.Fprintf(&report, "- Status: update failed; existing workflow references retained\n- Reason: %v\n", err)
  }
  fmt.Fprintf(&report, "\n### Go toolchain\n- Active: %s\n", activeGo)

  reportText := report.String()
  fmt.Printf("Toolchain update report:\n%s", reportText)
  if err := writeToolchainSummary(reportText); err != nil {
    return err
  }
  return commitToolchainUpdates()
}

// --- Go 模块版本与文件恢复辅助函数 ---
func moduleVersion(module string) string {
  output, err := exec.Command("go", "list", "-m", module).Output()
  if err != nil {
    return "unknown"
  }
  fields := strings.Fields(string(output))
  if len(fields) < 2 {
    return "unknown"
  }
  return fields[1]
}

func restoreModuleFiles(goMod, goSum []byte) {
  if len(goMod) > 0 {
    _ = os.WriteFile("go.mod", goMod, 0644)
  }
  if len(goSum) > 0 {
    _ = os.WriteFile("go.sum", goSum, 0644)
  } else {
    _ = os.Remove("go.sum")
  }
}

func runCommand(name string, args ...string) error {
  command := exec.Command(name, args...)
  command.Stdout = os.Stdout
  command.Stderr = os.Stderr
  return command.Run()
}

// --- GitHub Actions 版本自动更新 ---
func updateActionReferences(report *strings.Builder) error {
  path := filepath.Join(".github", "workflows", "build.yml")
  content, err := os.ReadFile(path)
  if err != nil {
    return err
  }
  updated := string(content)
  fmt.Fprintln(report, "\n### GitHub Actions")
  fmt.Fprintln(report, "| Action | Previous | Current | Result |")
  fmt.Fprintln(report, "|---|---|---|---|")
  for _, repository := range []string{"actions/checkout", "actions/setup-go"} {
    tag, err := latestStableRelease(repository)
    if err != nil {
      return err
    }
    expression := regexp.MustCompile("(uses:[[:space:]]+" + regexp.QuoteMeta(repository) + ")@([^[:space:]]+)")
    match := expression.FindStringSubmatch(updated)
    if len(match) != 3 {
      return fmt.Errorf("could not find %s reference", repository)
    }
    oldTag := match[2]
    updated = expression.ReplaceAllString(updated, "${1}@"+tag)
    status := "unchanged"
    if oldTag != tag {
      status = "updated"
    }
    fmt.Fprintf(report, "| %s | %s | %s | %s |\n", repository, oldTag, tag, status)
  }
  return os.WriteFile(path, []byte(updated), 0644)
}

func latestStableRelease(repository string) (string, error) {
  request, err := http.NewRequest(http.MethodGet, "https://api.github.com/repos/"+repository+"/releases/latest", nil)
  if err != nil {
    return "", err
  }
  request.Header.Set("Accept", "application/vnd.github+json")
  request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
  if token := os.Getenv("GH_TOKEN"); token != "" {
    request.Header.Set("Authorization", "Bearer "+token)
  }
  response, err := client.Do(request)
  if err != nil {
    return "", err
  }
  defer response.Body.Close()
  if response.StatusCode != http.StatusOK {
    return "", fmt.Errorf("%s latest release: HTTP %d", repository, response.StatusCode)
  }
  var release map[string]any
  if err := json.NewDecoder(response.Body).Decode(&release); err != nil {
    return "", err
  }
  tag, _ := release["tag_name"].(string)
  draft, _ := release["draft"].(bool)
  prerelease, _ := release["prerelease"].(bool)
  if draft || prerelease || !regexp.MustCompile("^v[0-9]+\\.[0-9]+\\.[0-9]+$").MatchString(tag) {
    return "", fmt.Errorf("%s latest release is not a stable semantic version", repository)
  }
  return tag, nil
}

// --- 工具链更新报告 ---
func writeToolchainSummary(report string) error {
  path := os.Getenv("GITHUB_STEP_SUMMARY")
  if path == "" {
    return nil
  }
  file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
  if err != nil {
    return err
  }
  defer file.Close()
  fmt.Fprintln(file, "## Toolchain update")
  fmt.Fprintln(file, report)
  return nil
}

func runtimeVersion() string {
  output, err := exec.Command("go", "version").Output()
  if err != nil {
    return "unknown"
  }
  return strings.TrimSpace(string(output))
}

// --- 工具链变更提交与推送 ---
func commitToolchainUpdates() error {
  diff := exec.Command("git", "diff", "--quiet", "--", "go.mod", "go.sum", ".github/workflows/build.yml")
  if err := diff.Run(); err == nil {
    return nil
  }

  commands := [][]string{
    {"config", "user.name", "github-actions[bot]"},
    {"config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com"},
    {"add", "go.mod", "go.sum", ".github/workflows/build.yml"},
    {"commit", "-m", "Update build tools"},
  }
  for _, args := range commands {
    if err := runCommand("git", args...); err != nil {
      return err
    }
  }

  for attempt := 1; attempt <= 3; attempt++ {
    if err := runCommand("git", "push", "origin", "HEAD:main"); err == nil {
      return nil
    }
    if attempt == 3 {
      break
    }
    if err := runCommand("git", "fetch", "origin", "main"); err != nil {
      return err
    }
    if err := runCommand("git", "rebase", "origin/main"); err != nil {
      return err
    }
  }
  return errors.New("could not push toolchain updates after three attempts")
}
