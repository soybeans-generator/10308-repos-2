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
   err := new(client).do()
   if err != nil {
      log.Fatal(err)
   }
}

type client struct {
   Widevine maya.FlagString
   cache    maya.Cache
   dash_id  maya.FlagString
   episode  maya.FlagString
   movie    maya.FlagString
   show     maya.FlagString
}

func (*client) Cache() string {
   return "/rosso/examples/pluto/client"
}

func (c *client) do() error {
   if err := c.cache.Setup(); err != nil {
      return err
   }
   if err := maya.CacheDecode(c); err != nil {
      if !os.IsNotExist(err) {
         return err
      }
   }
   flags := maya.FlagSet{
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "movie-address", Value: &c.movie},
      {Name: "show-address", Value: &c.show},
      {Name: "episode-id", Value: &c.episode},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case flags.IsSet(&c.Widevine):
      return maya.CacheEncode(c)
   case c.movie != "":
      return c.do_movie()
   case c.show != "":
      return c.do_show()
   case c.episode != "":
      return c.do_episode()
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

func (c *client) do_episode() error {
   var series pluto.Series
   err := maya.CacheDecode(&series)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = series.GetEpisodeUrl(string(c.episode))
   if err != nil {
      return err
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}

func (c *client) do_movie() error {
   series, err := pluto.FetchSeries(
      path.Base(string(c.movie)),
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

func (c *client) do_show() error {
   series, err := pluto.FetchSeries(
      path.Base(string(c.show)),
   )
   if err != nil {
      return err
   }
   fmt.Println(&series.Vod[0])
   return maya.CacheEncode(series)
}
