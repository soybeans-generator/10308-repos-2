package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/hboMax"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {PlayReady: "!"},
   {Initiate: "amer"},
   {Initiate: "apac"},
   {Initiate: "emea"},
   {Initiate: "latam"},
}

func do_login() error {
   var st hboMax.Cookie
   err := maya.CacheDecode(&st)
   if err != nil {
      return err
   }
   login, err := st.LoginRequest()
   if err != nil {
      return err
   }
   return maya.CacheEncode(login)
}

func main() {
   log.SetFlags(log.Ltime)
   if err := new(config).do(); err != nil {
      log.Print(err)
   }
}

func (c *config) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &c.settings},
      {Name: "playReady-folder", Value: &c.PlayReady},
      {Name: "initiate", Value: &c.initiate, Usage: hboMax.Markets},
      {Name: "login", Value: &c.login},
      {Name: "movie-id", Value: &c.movie_id},
      {Name: "edit-id", Value: &c.edit_id},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if c.settings {
      return maya.CachePrint(c)
   }
   if c.PlayReady != "" {
      return maya.CacheEncode(c)
   }
   if c.initiate != "" {
      return c.do_initiate()
   }
   if c.login {
      return do_login()
   }
   if c.movie_id != "" {
      return c.do_movie_id()
   }
   if c.edit_id != "" {
      return c.do_edit_id()
   }
   if c.dash_id != "" {
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "hboMax")
}

func (c *config) do_dash_id() error {
   var (
      manifest maya.Manifest
      playback hboMax.Playback
   )
   err := maya.CacheDecode(c, &manifest, &playback)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: playback.PlayReadyRequest,
   })
}

func (c *config) do_edit_id() error {
   var login hboMax.Login
   err := maya.CacheDecode(&login)
   if err != nil {
      return err
   }
   playback, err := hboMax.PlayReadyRequest(login.Token, string(c.edit_id))
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: playback.GetManifest()}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, playback)
}

func (c *config) do_initiate() error {
   st, err := hboMax.StRequest()
   if err != nil {
      return err
   }
   initiate, err := hboMax.InitiateRequest(st, string(c.initiate))
   if err != nil {
      return err
   }
   fmt.Println(initiate)
   return maya.CacheEncode(st)
}

func (c *config) do_movie_id() error {
   var login hboMax.Login
   err := maya.CacheDecode(&login)
   if err != nil {
      return err
   }
   results, err := hboMax.MovieRequest(login.Token, string(c.movie_id))
   if err != nil {
      return err
   }
   for i, result := range hboMax.MovieResults(results) {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(result)
   }
   return nil
}
