package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/canal"
   "fmt"
   "log"
   "net/http"
   "os"
   "path"
)

func (c *config) do_dash() error {
   var (
      manifest maya.Manifest
      player   canal.Player
   )
   err := maya.CacheDecode(c, &manifest, &player)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: player.FetchWidevine,
   })
}

func (c *config) do_email_password() error {
   ticket, err := canal.FetchTicket()
   if err != nil {
      return err
   }
   login, err := ticket.Login(string(c.email), string(c.password))
   if err != nil {
      return err
   }
   session, err := canal.FetchSession(login.SsoToken)
   if err != nil {
      return err
   }
   return maya.CacheEncode(session)
}

func (c *config) do_tracking() error {
   var session canal.Session
   err := maya.CacheDecode(&session)
   if err != nil {
      return err
   }
   player, err := session.Player(string(c.tracking))
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: player.Url}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, player)
}

func (c *config) do_tracking_season() error {
   var session canal.Session
   err := maya.CacheDecode(&session)
   if err != nil {
      return err
   }
   episodes, err := session.Episodes(string(c.tracking), int(c.season))
   if err != nil {
      return err
   }
   for i, episode := range episodes {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(&episode)
   }
   return nil
}
