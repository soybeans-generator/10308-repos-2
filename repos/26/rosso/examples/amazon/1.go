package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/amazon"
   "fmt"
   "log"
   "os"
)

func (c *config) do_initiate_login() error {
   codes, err := amazon.CreateCodePair(c.DeviceTypeId)
   if err != nil {
      return fmt.Errorf("failed to create code pair: %v", err)
   }
   fmt.Println(codes)
   return maya.CacheWrite("41.neocities.org/rosso/provider/amazon.CodePair.json", codes)
}

func (c *config) do_complete_login() error {
   code_pair := &amazon.CodePair{}
   err := maya.CacheRead("41.neocities.org/rosso/provider/amazon.CodePair.json", code_pair)
   if err != nil {
      return err
   }
   token_pair, err := amazon.PollRegister(code_pair, c.DeviceTypeId)
   if err != nil {
      return err
   }
   return maya.CacheWrite("41.neocities.org/rosso/provider/amazon.TokenPair.json", token_pair)
}

func (c *config) do_dash() error {
   actor_token := &amazon.ActorToken{}
   err := maya.CacheRead("41.neocities.org/rosso/provider/amazon.ActorToken.json", actor_token)
   if err != nil {
      return err
   }
   metadata := &amazon.PlaybackExperienceMetadata{}
   err = maya.CacheRead("41.neocities.org/rosso/provider/amazon.PlaybackExperienceMetadata.json", metadata)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   err = maya.CacheRead("41.neocities.org/maya.Manifest.json", &manifest)
   if err != nil {
      return err
   }
   // Fetch the license from Amazon
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm: maya.DrmPlayReady,
      License: func(signedRequest []byte) ([]byte, error) {
         return amazon.GetPlayReadyLicense(
            actor_token, metadata, signedRequest, c.DeviceTypeId,
         )
      },
      Device: c.PlayReady,
   })
}

func (c *config) do_playback() error {
   var token_pair amazon.TokenPair
   err := maya.CacheRead("41.neocities.org/rosso/provider/amazon.TokenPair.json", &token_pair)
   if err != nil {
      return err
   }
   err = token_pair.Refresh()
   if err != nil {
      return err
   }
   profile, err := amazon.GetPrimaryProfile(&token_pair, c.DeviceTypeId)
   if err != nil {
      return err
   }
   actor_token, err := amazon.GetActorToken(&token_pair, profile, c.DeviceTypeId)
   if err != nil {
      return err
   }
   resource, err := amazon.GetItemDetails(actor_token, c.Title, c.DeviceTypeId)
   if err != nil {
      return err
   }
   metadata, err := resource.GetPlaybackExperienceMetadata()
   if err != nil {
      return err
   }
   playback := amazon.VodPlaybackParams{
      ActorToken:                 actor_token,
      BitrateAdaptation:          c.BitrateAdaptation,
      DRMType:                    "PlayReady",
      DeviceTypeID:               c.DeviceTypeId,
      DynamicRangeFormat:         c.DynamicRange,
      MaxVideoResolution:         "2160p",
      PlaybackExperienceMetadata: metadata,
      TitleId:                    c.Title,
      VideoCodec:                 c.VideoCodec,
   }
   resources, err := playback.Fetch()
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = resources.PlaybackUrl()
   if err != nil {
      return err
   }
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite("41.neocities.org/maya.Manifest.json", manifest)
   if err != nil {
      return err
   }
   err = maya.CacheWrite("41.neocities.org/rosso/provider/amazon.ActorToken.json", actor_token)
   if err != nil {
      return err
   }
   return maya.CacheWrite("41.neocities.org/rosso/provider/amazon.PlaybackExperienceMetadata.json", metadata)
}

func (c *config) do_title() error {
   resource, err := amazon.GetItemDetails(nil, c.Title, c.DeviceTypeId)
   if err != nil {
      return err
   }
   fmt.Println(resource)
   return nil
}
