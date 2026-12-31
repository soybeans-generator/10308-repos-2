package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/stan"
   "fmt"
   "log"
   "os"
)

///

var configs = []config{
   {Dash: "!"},
   {Do: "activation"},
   {Do: "dash"},
   {Do: "program"},
   {Do: "token"},
   {PlayReady: "!"},
   {Program: 1},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do()
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Dash      string
   Do        string
   PlayReady string
   Program   int64

   uhd maya.FlagBool
   hdr maya.FlagBool
}

func (c *config) do() error {
   switch {
   case bool(c.activation):
      return c.do_activation()
   case bool(c.token):
      return c.do_token()
   case c.program_id >= 1:
      return c.do_program_id()
   case c.dash_id != "":
      return c.do_dash_id()
   }
}

func (c *config) do_activation() error {
   code, err := stan.FetchActivationCode()
   if err != nil {
      return err
   }
   fmt.Println(code)
   return maya.CacheEncode(code)
}

func (c *config) do_dash_id() error {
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

func (c *config) do_program_id() error {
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

func (c *config) do_token() error {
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
