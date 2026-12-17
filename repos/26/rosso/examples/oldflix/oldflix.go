package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/oldflix"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(client).do()
   if err != nil {
      log.Fatal(err)
   }
}

type client struct {
   browse   maya.FlagString
   cache    maya.Cache
   hls_id   maya.FlagInt
   password maya.FlagString
   username maya.FlagString
}

func (c *client) do() error {
   if err := c.cache.Setup(); err != nil {
      return err
   }
   flags := maya.FlagSet{
      {Name: "username", Value: &c.username, Needs: []string{"password"}},
      {Name: "password", Value: &c.password, Needs: []string{"username"}},
      {Name: "browse-id", Value: &c.browse},
      {Name: "hls-id", Value: &c.hls_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if c.username != "" {
      if c.password != "" {
         return c.do_username_password()
      }
   }
   if c.browse != "" {
      return c.do_browse()
   }
   if c.hls_id >= 1 {
      return c.do_hls_id()
   }
   return flags.Usage(os.Stderr, "oldflix")
}

func (c *client) do_browse() error {
   var login oldflix.Login
   err := maya.CacheDecode(&login)
   if err != nil {
      return err
   }
   browse, err := login.FetchBrowse(string(c.browse))
   if err != nil {
      return err
   }
   original, err := browse.GetOriginal()
   if err != nil {
      return err
   }
   watch, err := browse.FetchWatch(original.Id, login.Token)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: watch.Playlist[0].File}
   if err = manifest.HlsList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}

func (c *client) do_hls_id() error {
   var manifest maya.Manifest
   err := maya.CacheDecode(&manifest)
   if err != nil {
      return err
   }
   return manifest.HlsDownload(int(c.hls_id), nil)
}

func (c *client) do_username_password() error {
   login, err := oldflix.FetchLogin(string(c.username), string(c.password))
   if err != nil {
      return err
   }
   return maya.CacheEncode(login)
}
