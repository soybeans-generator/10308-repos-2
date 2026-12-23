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

type config map[string]string

func main() {
   log.SetFlags(log.Ltime)
   err := config{}.do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

///

func (c config) do(args []string) error {
   if len(args) == 0 {
      return errors.New("nbc nbc.txt [write]")
   }
   name := args[0]
   // READ
   if len(args) == 1 {
      var err error
      c, err = maya.ConfigRead(name)
      if err != nil {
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
   // WRITE
   
   
   
   data, err := maya.ConfigWrite(c)
   if err != nil {
      return err
   }
   log.Println("WriteFile", name)
   return os.WriteFile(name, []byte(data), os.ModePerm)
}

func (c *config) do_address() error {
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

func (c *config) do_dash() error {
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

func (c *config) manifest() string {
   return filepath.Join(c.Cache, "rosso/research/nbc/manifest")
}
