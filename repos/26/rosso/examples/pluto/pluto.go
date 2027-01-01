package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/pluto"
   "log"
   "os"
   "path"
)

var configs = []config{
   {Widevine: "!"},
   {Movie: "!"},
   {Dash: "!"},
   {Do: "movie"},
   {Do: "dash"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Widevine string
   Movie    string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("pluto write")
      log.Print("pluto read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("pluto.txt", configs)
   }
   err := maya.ConfigRead("pluto.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "movie":
      return c.do_movie()
   case "dash":
      return c.do_dash()
   }
   return nil
}
func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmWidevine,
      License: pluto.FetchWidevine,
      Device:  c.Widevine,
   })
}

func (c *config) do_movie() error {
   series, err := pluto.FetchSeries(path.Base(c.Movie))
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: series.GetMovieUrl()}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   return maya.CacheWrite(&manifest)
}
