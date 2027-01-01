package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/pluto"
   "fmt"
   "log"
   "os"
   "path"
)

func (c *config) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &c.settings},
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "movie-address", Value: &c.movie_address},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(c.settings):
      return maya.CachePrint(c)
   case c.Widevine != "":
      return maya.CacheEncode(c)
   case c.movie_address != "":
      return c.do_movie_address()
   case c.dash_id != "":
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "pluto")
}

func (c *config) do_dash_id() error {
   var manifest maya.Manifest
   err := maya.CacheDecode(&manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: pluto.FetchWidevine,
   })
}

func (c *config) do_movie_address() error {
   series, err := pluto.FetchSeries(
      path.Base(string(c.movie_address)),
   )
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: series.GetMovieUrl()}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}
