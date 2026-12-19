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
   if err := new(settings).do(); err != nil {
      log.Fatal(err)
   }
}

type settings struct {
   settings maya.FlagBool
   Widevine maya.FlagString
   dash_id  maya.FlagString
   episode  maya.FlagString
   movie    maya.FlagString
   show     maya.FlagString
}

func (*settings) Cache() string {
   return "rosso/examples/pluto/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "widevine-folder", Value: &s.Widevine},
      {Name: "movie-address", Value: &s.movie},
      {Name: "show-address", Value: &s.show},
      {Name: "episode-id", Value: &s.episode},
      {Name: "dash-id", Value: &s.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(s.settings):
      return maya.CachePrint(s)
   case flags.IsSet(&s.Widevine):
      return maya.CacheEncode(s)
   case s.movie != "":
      return s.do_movie()
   case s.show != "":
      return s.do_show()
   case s.episode != "":
      return s.do_episode()
   case s.dash_id != "":
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "pluto")
}

func (s *settings) do_dash_id() error {
   var manifest maya.Manifest
   err := maya.CacheDecode(&manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.Widevine),
      Drm:     maya.DrmWidevine,
      License: pluto.FetchWidevine,
   })
}

func (s *settings) do_episode() error {
   var series pluto.Series
   err := maya.CacheDecode(&series)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = series.GetEpisodeUrl(string(s.episode))
   if err != nil {
      return err
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}

func (s *settings) do_movie() error {
   series, err := pluto.FetchSeries(
      path.Base(string(s.movie)),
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

func (s *settings) do_show() error {
   series, err := pluto.FetchSeries(
      path.Base(string(s.show)),
   )
   if err != nil {
      return err
   }
   fmt.Println(&series.Vod[0])
   return maya.CacheEncode(series)
}
