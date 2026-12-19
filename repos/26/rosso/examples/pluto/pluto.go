package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/pluto"
   "fmt"
   "log"
   "os"
   "path"
)

func main() {
   log.SetFlags(log.Ltime)
   if err := new(client).do(); err != nil {
      log.Fatal(err)
   }
}

type client struct {
   settings      maya.FlagBool
   Widevine      maya.FlagString
   movie_address maya.FlagString
   show_address  maya.FlagString
   episode_id    maya.FlagString
   dash_id       maya.FlagString
}

func (*client) Cache() string {
   return "rosso/examples/pluto/client"
}

func (c *client) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &c.settings},
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "movie-address", Value: &c.movie_address},
      {Name: "show-address", Value: &c.show_address},
      {Name: "episode-id", Value: &c.episode_id},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(c.settings):
      return maya.CachePrint(c)
   case flags.IsSet(&c.Widevine):
      return maya.CacheEncode(c)
   case c.movie_address != "":
      return c.do_movie_address()
   case c.show_address != "":
      return c.do_show_address()
   case c.episode_id != "":
      return c.do_episode_id()
   case c.dash_id != "":
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "pluto")
}

func (c *client) do_dash_id() error {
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

func (c *client) do_episode_id() error {
   var series pluto.Series
   err := maya.CacheDecode(&series)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = series.GetEpisodeUrl(string(c.episode_id))
   if err != nil {
      return err
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}

func (c *client) do_movie_address() error {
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

func (c *client) do_show_address() error {
   series, err := pluto.FetchSeries(
      path.Base(string(c.show_address)),
   )
   if err != nil {
      return err
   }
   fmt.Println(&series.Vod[0])
   return maya.CacheEncode(series)
}
