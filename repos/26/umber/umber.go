package main

import (
   "log"
   "os"
   "path/filepath"
)

const umber = "D:/41.neocities.org/umber"

var files = []string{
   "miller-display-italic.woff2",
   "overpass.woff2",
   "umber.css",
   "umber.png",
   "index.html",
   "umber.js",
   "umber.json",
}

func copyFiles() error {
   if err := os.RemoveAll(umber); err != nil {
      return err
   }
   if err := os.MkdirAll(umber, 0755); err != nil {
      return err
   }
   for _, f := range files {
      data, err := os.ReadFile(f)
      if err != nil {
         return err
      }
      dst := filepath.Join(umber, f)
      if err := os.WriteFile(dst, data, 0644); err != nil {
         return err
      }
   }
   return nil
}

func main() {
   if err := copyFiles(); err != nil {
      log.Print(err)
   }
}
