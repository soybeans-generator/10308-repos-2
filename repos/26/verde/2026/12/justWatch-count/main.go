package main // main.go

import (
   "cmp"
   "encoding/json/v2"
   "fmt"
   "log"
   "os"
   "slices"
   "strings"
)

func main() {
   if len(os.Args) < 2 {
      log.Fatalf("Usage: %s <file.json>", os.Args[0])
   }
   if err := run(os.Args[1]); err != nil {
      log.Fatal(err)
   }
}

func run(filePath string) error {
   fileBytes, err := os.ReadFile(filePath)
   if err != nil {
      return fmt.Errorf("failed to read file '%s': %w", filePath, err)
   }

   var inputs []ProviderInput
   if err := json.Unmarshal(fileBytes, &inputs); err != nil {
      return fmt.Errorf("failed to parse JSON data: %w", err)
   }

   var results []Result

   for i, input := range inputs {
      path := strings.TrimSpace(input.Path)
      if path == "" {
         continue
      }
      date := strings.TrimSpace(input.Date)

      // Progress indicator (writes to stderr)
      log.Printf("[%d/%d] Processing: %s...", i+1, len(inputs), path)

      // 1. Get Locale from Path
      locale, err := fetchLocaleFromPath(path)
      if err != nil {
         return fmt.Errorf("[%s] failed to get metadata: %w", path, err)
      }

      parts := strings.Split(locale, "_")
      if len(parts) != 2 {
         return fmt.Errorf("[%s] invalid locale format received: %s", path, locale)
      }
      // Extract country directly from the path to match user examples (e.g. /uk/ -> UK)
      pathSegments := strings.Split(strings.Trim(path, "/"), "/")
      displayCountry := strings.ToUpper(pathSegments[0])

      // 2. Resolve the Package Code & Clear Name using the Locale & Path
      pkgCode, clearName, err := resolvePackageFromPath(path, locale)
      if err != nil {
         return fmt.Errorf("[%s] failed to resolve package code: %w", path, err)
      }

      // 3. Fetch the Total Count (using the API's actual country code from locale, e.g. US, GB, CZ)
      apiCountry := parts[1]
      totalCount, err := fetchTotalCount(pkgCode, apiCountry)
      if err != nil {
         return fmt.Errorf("[%s] failed to fetch total count: %w", path, err)
      }

      // Show completion for this item (writes to stderr)
      log.Printf("[%d/%d] Done: [%s] %s -> %d titles", i+1, len(inputs), displayCountry, clearName, totalCount)

      results = append(results, Result{
         Count:     totalCount,
         Country:   displayCountry,
         ClearName: clearName,
         Path:      path,
         Date:      date,
      })
   }

   // --- First Table: Sorted by Title Count DESC ---
   slices.SortFunc(results, func(a, b Result) int {
      return cmp.Compare(b.Count, a.Count)
   })

   fmt.Println("\n| Titles | Country | Provider |")
   fmt.Println("|---|---|---|")
   for _, r := range results {
      fmt.Printf("| %d | %s | [%s] |\n", r.Count, r.Country, r.ClearName)
   }

   // --- Second Table: Sorted by Date DESC with chronological Yearly Count ---

   // 1. Sort ASC by Date to assign chronological counts (oldest = 1)
   slices.SortFunc(results, func(a, b Result) int {
      return cmp.Compare(a.Date, b.Date)
   })

   var currentYear string
   var yearCount int
   for i := range results {
      results[i].TotalRank = i + 1

      year := ""
      if len(results[i].Date) >= 4 {
         year = results[i].Date[:4]
      }

      if year != currentYear {
         currentYear = year
         yearCount = 1
      } else {
         yearCount++
      }
      results[i].YearRank = yearCount
   }

   // 2. Sort DESC by Date for display
   slices.SortFunc(results, func(a, b Result) int {
      return cmp.Compare(b.Date, a.Date)
   })

   fmt.Println("\n| Date | Country | Provider | Count Year | Count |")
   fmt.Println("|---|---|---|---|---|")

   for _, r := range results {
      // Printed without Markdown link brackets for the provider
      fmt.Printf("| %s | %s | %s | %d | %d |\n", r.Date, r.Country, r.ClearName, r.YearRank, r.TotalRank)
   }

   fmt.Println()

   // Print Markdown Links (writes to stdout)
   // Used only by the first table
   for _, r := range results {
      fmt.Printf("[%s]:https://justwatch.com%s?tomatoMeter=%d\n", r.ClearName, r.Path, TomatoMeterMin)
   }

   return nil
}

// Struct to read the updated JSON format
type ProviderInput struct {
   Path string `json:"path"`
   Date string `json:"date"`
}

// Result models the final data for our Markdown tables
type Result struct {
   Count     int
   Country   string
   ClearName string
   Path      string
   Date      string
   YearRank  int
   TotalRank int
}
