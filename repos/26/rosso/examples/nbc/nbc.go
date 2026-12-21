package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/nbc"
   "encoding/json/jsontext"
   "encoding/json/v2"
   "errors"
   "log"
   "os"
   "path/filepath"
)

func main() {
   log.SetFlags(log.Ltime)
   if err := new(configuration).do(os.Args); err != nil {
      log.Fatal(err)
   }
}

type configuration struct {
   Address  string
   Cache    string
   Dash     string
   Do       string
   Widevine string
}

func (c *configuration) do(args []string) error {
   if len(args) != 2 {
      return errors.New("nbc nbc.json")
   }
   name := args[1]
   data, err := os.ReadFile(name)
   if err != nil {
      data, err = json.Marshal(c, jsontext.Multiline(true))
      if err != nil {
         return err
      }
      log.Println("WriteFile", name)
      return os.WriteFile(name, data, os.ModePerm)
   }
   if err = json.Unmarshal(data, c); err != nil {
      return err
   }
   switch c.Do {
   case "Address":
      return c.do_address()
   case "Dash":
      return c.do_dash()
   }
   return nil
}

func (c *configuration) do_address() error {
   name, err := nbc.GetName(c.Address)
   if err != nil {
      return err
   }
   metadata, err := nbc.FetchMetadata(name)
   if err != nil {
      return err
   }
   stream, err := metadata.FetchStream()
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: stream.GetManifest()}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheWrite(c.manifest(), manifest)
}

func (c *configuration) do_dash() error {
   var manifest maya.Manifest
   if err := maya.CacheRead(c.manifest(), &manifest); err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Device:  c.Widevine,
      Drm:     maya.DrmWidevine,
      License: nbc.FetchWidevine,
   })
}

func (c *configuration) manifest() string {
   return filepath.Join(c.Cache, "rosso/research/nbc/manifest")
}
