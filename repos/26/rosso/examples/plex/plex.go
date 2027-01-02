package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/plex"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Address: "!"},
   {Dash: "!"},
   {Do: "address"},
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
   Address  string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("plex write")
      log.Print("plex read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("plex.txt", configs)
   }
   err := maya.ConfigRead("plex.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "address":
      return c.do_address()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_address() error {
   path, err := plex.ParsePath(c.Address)
   if err != nil {
      return err
   }
   user, err := plex.CreateUser()
   if err != nil {
      return err
   }
   match, err := plex.GetMetadataMatches(path, user)
   if err != nil {
      return err
   }
   vod_metadata, err := plex.GetVodMetadata(&match.Metadata[0], user)
   if err != nil {
      return err
   }
   media, err := vod_metadata.GetDash()
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: media.GetManifest(user)}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   err = maya.CacheWrite(media)
   if err != nil {
      return err
   }
   return maya.CacheWrite(user)
}

func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   media := &plex.Media{}
   err = maya.CacheRead(media)
   if err != nil {
      return err
   }
   user := &plex.User{}
   err = maya.CacheRead(user)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:    maya.DrmWidevine,
      Device: c.Widevine,
      License: func(body []byte) ([]byte, error) {
         return plex.AcquireWidevineLicense(media, user, body)
      },
   })
}
