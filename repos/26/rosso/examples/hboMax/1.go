package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/hboMax"
   "fmt"
   "log"
   "os"
)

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
   return maya.CacheWrite(login)
}

func (c *config) do_movie() error {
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

func (c *config) do_dash() error {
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

func (c *config) do_edit() error {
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
   return maya.CacheWrite(&manifest, playback)
}
