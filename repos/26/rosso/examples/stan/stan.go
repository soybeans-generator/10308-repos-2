package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/stan"
   "fmt"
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
   PlayReady  maya.FlagString
   activation maya.FlagBool
   cache      maya.Cache
   dash_id    maya.FlagString
   hdr        maya.FlagBool
   program_id maya.FlagInt
   token      maya.FlagBool
   uhd        maya.FlagBool
}

func (*client) Cache() string {
   return "/rosso/examples/stan/client"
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
      {Name: "playReady-folder", Value: &c.PlayReady},
      {Name: "activation", Value: &c.activation},
      {Name: "token", Value: &c.token},
      {Name: "program-id", Value: &c.program_id},
      {Name: "uhd", Value: &c.uhd, Needs: []string{"program-id"}},
      {Name: "hdr", Value: &c.hdr, Needs: []string{"program-id"}},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if flags.IsSet(&c.PlayReady) {
      return maya.CacheEncode(c)
   }
   if c.activation {
      return c.do_activation()
   }
   if c.token {
      return c.do_token()
   }
   if c.program_id >= 1 {
      return c.do_program_id()
   }
   if c.dash_id != "" {
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "stan")
}

func (c *client) do_activation() error {
   code, err := stan.FetchActivationCode()
   if err != nil {
      return err
   }
   fmt.Println(code)
   return maya.CacheEncode(code)
}

func (c *client) do_dash_id() error {
   var (
      manifest maya.Manifest
      media    stan.Media
   )
   err := maya.CacheDecode(&manifest, &media)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: media.LicensePlayReady,
   })
}

func (c *client) do_program_id() error {
   var token stan.WebToken
   err := maya.CacheDecode(&token)
   if err != nil {
      return err
   }

   var quality stan.Quality
   switch {
   case bool(c.uhd):
      quality = stan.QualityUhd
   case bool(c.hdr):
      quality = stan.QualityUhdHdr
   }

   session, err := token.FetchSession(quality)
   if err != nil {
      return err
   }
   media, err := session.FetchMedia(int(c.program_id), quality.String(), "playready")
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = media.BaseUrl(stan.BaseUrl[0])
   if err != nil {
      return err
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, media)
}

func (c *client) do_token() error {
   var code stan.ActivationCode
   err := maya.CacheDecode(&code)
   if err != nil {
      return err
   }
   token, err := code.FetchToken()
   if err != nil {
      return err
   }
   return maya.CacheEncode(token)
}
