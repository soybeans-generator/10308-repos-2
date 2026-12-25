package amazon

import "fmt"

func cache(name string) string {
   return fmt.Sprintf("41.neocities.org/rosso/provider/amazon.%s.json", name)
}

// ActorToken represents an actor-specific access token.
type ActorToken struct {
   Token string `json:"token"`
}

func (*ActorToken) Cache() string {
   return cache("ActorToken")
}

// CodePair represents the public and private codes used for device linking.
type CodePair struct {
   PublicCode  string `json:"public_code"`
   PrivateCode string `json:"private_code"`
}

func (*CodePair) Cache() string {
   return cache("CodePair")
}

// PlaybackExperienceMetadata contains the envelope and related data needed for playback requests.
type PlaybackExperienceMetadata struct {
   PlaybackEnvelope string `json:"playbackEnvelope"`
   ExpiryTime       int64  `json:"expiryTime"`
   CorrelationId    string `json:"correlationId"`
}

func (*PlaybackExperienceMetadata) Cache() string {
   return cache("PlaybackExperienceMetadata")
}

// TokenPair represents the access and refresh tokens returned upon successful
// registration
type TokenPair struct {
   AccessToken  string `json:"access_token"`
   RefreshToken string `json:"refresh_token"`
}

func (*TokenPair) Cache() string {
   return cache("TokenPair")
}
