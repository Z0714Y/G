package main

import (
  "crypto/sha256"
  "encoding/base64"
  "encoding/hex"
  "encoding/json"
  "errors"
  "fmt"
  "io"
  "net/http"
  "os"
  "os/exec"
  "path/filepath"
  "strconv"
  "strings"
  "time"
)

// --- GitHub Release 数据结构 ---
type releaseAsset struct {
  Name   string `json:"name"`
  Digest string `json:"digest"`
}

type githubRelease struct {
  ID      int64          `json:"id"`
  TagName string         `json:"tag_name"`
  Draft   bool           `json:"draft"`
  Assets  []releaseAsset `json:"assets"`
}

// --- 数据库发布总流程：比对、恢复、提交与发布 ---
func publishDatabases(result buildResult) error {
  repository := os.Getenv("GITHUB_REPOSITORY")
  if repository == "" || os.Getenv("GH_TOKEN") == "" {
    return errors.New("GITHUB_REPOSITORY and GH_TOKEN are required")
  }

  branchSHA, branchExists, err := currentBranchSHA(repository)
  if err != nil {
    return err
  }

  published := make(map[string][]byte, 2)
  current := make(map[string][]byte, 2)
  oldHashes := make(map[string]string, 2)
  if branchExists {
    for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
      data, found, err := fetchPublishedDatabase(repository, branchSHA, name)
      if err != nil {
        return err
      }
      if found {
        published[name] = data
        current[name] = data
        oldHashes[name] = hashBytes(data)
      }
    }
  }

  built := map[string]databaseResult{
    "cn.mmdb": result.CN,
    "asn.mmdb": result.ASN,
  }
  force := os.Getenv("FORCE_PUBLISH") == "true"
  shouldPublish := make(map[string]bool, 2)
  releaseFiles := make([]string, 0, 2)
  for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
    item := built[name]
    if !item.Success {
      continue
    }
    data, err := os.ReadFile(item.Path)
    if err != nil {
      return err
    }
    if hashBytes(data) != item.SHA256 {
      return fmt.Errorf("%s changed after validation", name)
    }
    if force || item.SHA256 != oldHashes[name] {
      shouldPublish[name] = true
      releaseFiles = append(releaseFiles, name)
    }
    current[name] = data
  }

  releases, err := listReleases(repository)
  if err != nil {
    return err
  }

  recovered := 0
  for _, release := range releases {
    if !release.Draft || !releaseMatches(release, published) {
      continue
    }
    if err := publishRelease(repository, release.ID); err != nil {
      return err
    }
    recovered++
  }

  var releaseTag string
  var pendingRelease githubRelease
  hasPendingRelease := false
  if len(releaseFiles) > 0 {
    pendingRelease, hasPendingRelease = findMatchingDraft(releases, releaseFiles, built)
    if hasPendingRelease {
      releaseTag = pendingRelease.TagName
    } else {
      releaseTag, err = nextReleaseTag(releases)
      if err != nil {
        return err
      }
      notes := releaseNotes(result, releaseFiles)
      args := []string{"release", "create", releaseTag}
      for _, name := range releaseFiles {
        args = append(args, filepath.Join("output", name))
      }
      args = append(args, "--draft", "--title", releaseTag, "--notes", notes)
      if _, err := ghCommand(args...); err != nil {
        return err
      }
      releases, err = listReleases(repository)
      if err != nil {
        return err
      }
      pendingRelease, hasPendingRelease = findRelease(releases, releaseTag, true)
      if !hasPendingRelease {
        return fmt.Errorf("draft Release %s was not found after creation", releaseTag)
      }
    }
  }

  shouldCommit := shouldPublish["cn.mmdb"] || shouldPublish["asn.mmdb"]
  if shouldCommit {
    commitSHA, err := createDatabaseCommit(repository, branchSHA, branchExists, current)
    if err != nil {
      return err
    }
    if err := updateDatabaseBranch(repository, branchExists, commitSHA); err != nil {
      return err
    }
  }

  if hasPendingRelease {
    if err := publishRelease(repository, pendingRelease.ID); err != nil {
      return err
    }
  }

  cdnFailed := false
  for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
    if !shouldPublish[name] {
      continue
    }
    url := "https://purge.jsdelivr.net/gh/" + repository + "@mmdb/" + name
    request, err := http.NewRequest(http.MethodGet, url, nil)
    if err != nil {
      cdnFailed = true
      continue
    }
    response, err := client.Do(request)
    if err != nil {
      cdnFailed = true
      continue
    }
    io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
    response.Body.Close()
    if response.StatusCode < 200 || response.StatusCode >= 300 {
      cdnFailed = true
    }
  }

  summaryPath := os.Getenv("GITHUB_STEP_SUMMARY")
  if summaryPath != "" {
    file, err := os.OpenFile(summaryPath, os.O_APPEND|os.O_WRONLY, 0644)
    if err == nil {
      branchStatus := "unchanged"
      if shouldCommit {
        branchStatus = "committed"
      }
      fmt.Fprintf(file, "\n## Publication\n\n- mmdb branch: %s\n- Recovered pending Releases: %d\n", branchStatus, recovered)
      if releaseTag != "" {
        fmt.Fprintf(file, "- Release: [%s](https://github.com/%s/releases/tag/%s)\n", releaseTag, repository, releaseTag)
      } else {
        fmt.Fprintln(file, "- Release: not created (no database selected for publication)")
      }
      if cdnFailed {
        fmt.Fprintln(file, "- jsDelivr purge: failed")
      } else {
        fmt.Fprintln(file, "- jsDelivr purge: success")
      }
      file.Close()
    }
  }
  if cdnFailed {
    fmt.Fprintln(os.Stderr, "jsDelivr purge failed; database publication remains valid")
  }
  return nil
}

// --- mmdb 分支读取与数据库文件获取 ---
func currentBranchSHA(repository string) (string, bool, error) {
  output, err := ghCommand("api", "repos/"+repository+"/git/ref/heads/mmdb")
  if err != nil {
    if strings.Contains(string(output), "Not Found") || strings.Contains(string(output), "404") {
      return "", false, nil
    }
    return "", false, err
  }
  var ref struct {
    Object struct {
      SHA string `json:"sha"`
    } `json:"object"`
  }
  if err := json.Unmarshal(output, &ref); err != nil {
    return "", false, err
  }
  if ref.Object.SHA == "" {
    return "", false, errors.New("mmdb branch response has no commit SHA")
  }
  return ref.Object.SHA, true, nil
}

func fetchPublishedDatabase(repository, branchSHA, name string) ([]byte, bool, error) {
  url := "https://raw.githubusercontent.com/" + repository + "/" + branchSHA + "/" + name
  request, err := http.NewRequest(http.MethodGet, url, nil)
  if err != nil {
    return nil, false, err
  }
  response, err := client.Do(request)
  if err != nil {
    return nil, false, err
  }
  defer response.Body.Close()
  if response.StatusCode == http.StatusNotFound {
    return nil, false, nil
  }
  if response.StatusCode != http.StatusOK {
    return nil, false, fmt.Errorf("fetch current %s: HTTP %d", name, response.StatusCode)
  }
  data, err := io.ReadAll(io.LimitReader(response.Body, 512<<20))
  if err != nil {
    return nil, false, err
  }
  if len(data) == 0 || len(data) >= 512<<20 {
    return nil, false, fmt.Errorf("current %s is empty or exceeds size limit", name)
  }
  return data, true, nil
}

func createDatabaseCommit(repository, parent string, branchExists bool, databases map[string][]byte) (string, error) {
  type treeEntry struct {
    Path string `json:"path"`
    Mode string `json:"mode"`
    Type string `json:"type"`
    SHA  string `json:"sha"`
  }
  entries := make([]treeEntry, 0, 2)
  for _, name := range []string{"cn.mmdb", "asn.mmdb"} {
    data, ok := databases[name]
    if !ok {
      continue
    }
    payload := map[string]string{
      "content": base64.StdEncoding.EncodeToString(data),
      "encoding": "base64",
    }
    output, err := ghAPI(http.MethodPost, "repos/"+repository+"/git/blobs", payload)
    if err != nil {
      return "", err
    }
    var blob struct {
      SHA string `json:"sha"`
    }
    if err := json.Unmarshal(output, &blob); err != nil {
      return "", err
    }
    entries = append(entries, treeEntry{Path: name, Mode: "100644", Type: "blob", SHA: blob.SHA})
  }

  treeOutput, err := ghAPI(http.MethodPost, "repos/"+repository+"/git/trees", map[string]any{"tree": entries})
  if err != nil {
    return "", err
  }
  var tree struct {
    SHA string `json:"sha"`
  }
  if err := json.Unmarshal(treeOutput, &tree); err != nil {
    return "", err
  }

  payload := map[string]any{
    "message": "Update MMDB databases",
    "tree": tree.SHA,
  }
  if branchExists {
    payload["parents"] = []string{parent}
  } else {
    payload["parents"] = []string{}
  }
  commitOutput, err := ghAPI(http.MethodPost, "repos/"+repository+"/git/commits", payload)
  if err != nil {
    return "", err
  }
  var commit struct {
    SHA string `json:"sha"`
  }
  if err := json.Unmarshal(commitOutput, &commit); err != nil {
    return "", err
  }
  if commit.SHA == "" {
    return "", errors.New("GitHub did not return the database commit SHA")
  }
  return commit.SHA, nil
}

func updateDatabaseBranch(repository string, exists bool, newSHA string) error {
  if exists {
    payload := map[string]any{"sha": newSHA, "force": false}
    _, err := ghAPI(http.MethodPatch, "repos/"+repository+"/git/refs/heads/mmdb", payload)
    return err
  }
  payload := map[string]string{"ref": "refs/heads/mmdb", "sha": newSHA}
  _, err := ghAPI(http.MethodPost, "repos/"+repository+"/git/refs", payload)
  return err
}

// --- Release 查询与版本标签管理 ---
func listReleases(repository string) ([]githubRelease, error) {
  output, err := ghCommand("api", "--paginate", "--slurp", "repos/"+repository+"/releases?per_page=100")
  if err != nil {
    return nil, err
  }
  var pages []json.RawMessage
  if err := json.Unmarshal(output, &pages); err != nil {
    return nil, err
  }
  releases := make([]githubRelease, 0)
  for _, page := range pages {
    var items []githubRelease
    if err := json.Unmarshal(page, &items); err != nil {
      return nil, err
    }
    releases = append(releases, items...)
  }
  return releases, nil
}

func nextReleaseTag(releases []githubRelease) (string, error) {
  now := time.Now().In(time.FixedZone("CST", 8*60*60))
  return nextReleaseTagAt(releases, now), nil
}

func nextReleaseTagAt(releases []githubRelease, now time.Time) string {
  date := now.Format("2006.01.02")
  dailyMax := make(map[string]int)
  cumulativeMax, cumulativeDate := 0, ""

  for _, release := range releases {
    releaseDate, cumulative, daily, ok := parseReleaseTag(release.TagName)
    if !ok {
      continue
    }
    if daily > dailyMax[releaseDate] {
      dailyMax[releaseDate] = daily
    }
    if cumulative > cumulativeMax || cumulative == cumulativeMax && releaseDate > cumulativeDate {
      cumulativeMax, cumulativeDate = cumulative, releaseDate
    }
  }

  cumulativeTotal := cumulativeMax
  for releaseDate, daily := range dailyMax {
    if releaseDate > cumulativeDate {
      cumulativeTotal += daily
    }
  }

  return fmt.Sprintf("%s.%d.%d", date, cumulativeTotal+1, dailyMax[date]+1)
}

func parseReleaseTag(tag string) (string, int, int, bool) {
  tag = strings.TrimPrefix(tag, "v")
  parts := strings.Split(tag, ".")
  if len(parts) != 4 && len(parts) != 5 {
    return "", 0, 0, false
  }

  date := strings.Join(parts[:3], ".")
  if _, err := time.Parse("2006.01.02", date); err != nil {
    return "", 0, 0, false
  }

  if len(parts) == 4 {
    daily, err := strconv.Atoi(parts[3])
    if err != nil || daily < 1 {
      return "", 0, 0, false
    }
    return date, 0, daily, true
  }

  cumulative, err := strconv.Atoi(parts[3])
  if err != nil || cumulative < 1 {
    return "", 0, 0, false
  }
  daily, err := strconv.Atoi(parts[4])
  if err != nil || daily < 1 {
    return "", 0, 0, false
  }
  return date, cumulative, daily, true
}

func releaseNotes(result buildResult, files []string) string {
  now := time.Now().In(time.FixedZone("CST", 8*60*60))
  notes := fmt.Sprintf("Build time: %s CST\nTrigger: %s\n", now.Format("2006-01-02 15:04:05"), result.Trigger)
  for _, name := range files {
    item := result.CN
    if name == "asn.mmdb" {
      item = result.ASN
    }
    notes += fmt.Sprintf("%s SHA-256: %s\n", name, item.SHA256)
  }
  return notes
}

func findRelease(releases []githubRelease, tag string, draft bool) (githubRelease, bool) {
  for _, release := range releases {
    if release.TagName == tag && release.Draft == draft {
      return release, true
    }
  }
  return githubRelease{}, false
}

func findMatchingDraft(releases []githubRelease, files []string, built map[string]databaseResult) (githubRelease, bool) {
  for _, release := range releases {
    if !release.Draft || len(release.Assets) != len(files) {
      continue
    }
    expected := make(map[string]string, len(files))
    for _, name := range files {
      expected[name] = "sha256:" + built[name].SHA256
    }
    for _, asset := range release.Assets {
      if expected[asset.Name] == "" || expected[asset.Name] != asset.Digest {
        break
      }
      delete(expected, asset.Name)
    }
    if len(expected) == 0 {
      return release, true
    }
  }
  return githubRelease{}, false
}

func releaseMatches(release githubRelease, databases map[string][]byte) bool {
  if len(release.Assets) == 0 || len(release.Assets) > 2 {
    return false
  }
  for _, asset := range release.Assets {
    data, ok := databases[asset.Name]
    if !ok || asset.Digest != "sha256:"+hashBytes(data) {
      return false
    }
  }
  return true
}

// --- Release 草稿发布与 GitHub API 请求 ---
func publishRelease(repository string, id int64) error {
  _, err := ghAPI(http.MethodPatch, fmt.Sprintf("repos/%s/releases/%d", repository, id), map[string]bool{"draft": false})
  return err
}

func ghAPI(method, endpoint string, payload any) ([]byte, error) {
  args := []string{"api", "--method", method, endpoint, "--input", "-"}
  data, err := json.Marshal(payload)
  if err != nil {
    return nil, err
  }
  return ghCommandInput(data, args...)
}

func ghCommand(args ...string) ([]byte, error) {
  return ghCommandInput(nil, args...)
}

func ghCommandInput(input []byte, args ...string) ([]byte, error) {
  command := exec.Command("gh", args...)
  if input != nil {
    command.Stdin = bytes.NewReader(input)
  }
  output, err := command.CombinedOutput()
  if err != nil {
    return output, fmt.Errorf("gh %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
  }
  return output, nil
}

// --- GitHub 命令封装与数据哈希 ---
func hashBytes(data []byte) string {
  sum := sha256.Sum256(data)
  return hex.EncodeToString(sum[:])
}

