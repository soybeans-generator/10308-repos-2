package main

import (
   "encoding/json/jsontext"
   "flag"
   "fmt"
   "log"
   "os"
)

func compactJSONFile(inFile, outFile string) error {
   inputJSON, err := os.ReadFile(inFile)
   if err != nil {
      return fmt.Errorf("failed to read input file: %w", err)
   }

   value := jsontext.Value(inputJSON)
   if err := value.Compact(); err != nil {
      return fmt.Errorf("invalid JSON input: %w", err)
   }

   if err := os.WriteFile(outFile, value, os.ModePerm); err != nil {
      return fmt.Errorf("failed to write to output file: %w", err)
   }

   log.Printf("Successfully compacted '%s' into '%s'\n", inFile, outFile)
   log.Printf("Input size:  %d bytes\n", len(inputJSON))
   log.Printf("Output size: %d bytes\n", len(value))

   return nil
}

func main() {
   inputFile := flag.String("i", "", "Path to the input JSON file (required)")
   outputFile := flag.String("o", "", "Path to the output JSON file (required)")
   flag.Parse()

   if *inputFile == "" || *outputFile == "" {
      flag.Usage()
      os.Exit(1)
   }

   if err := compactJSONFile(*inputFile, *outputFile); err != nil {
      log.Fatal(err)
   }
}
