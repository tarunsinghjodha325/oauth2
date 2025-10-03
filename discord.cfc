/**
 * discord.cfc
 * Provider component for Discord OAuth2
 * Docs: https://discord.com/developers/docs/topics/oauth2
 *
 * Usage:
 *   // Step 1: init with your app creds + redirect URI
 *   var oDiscord = new discord(
 *     client_id     = "YOUR_CLIENT_ID",
 *     client_secret = "YOUR_CLIENT_SECRET",
 *     redirect_uri  = "https://your.app/oauth/discord/callback"
 *   );
 *
 *   // Step 2: build auth URL (include scopes and optional state/PKCE)
 *   var authURL = oDiscord.buildRedirectToAuthURL(
 *     scope = [ "identify", "email" ],
 *     state = createUUID(),
 *     // --- PKCE (optional) ---
 *     // code_challenge = "<S256 challenge>",
 *     // code_challenge_method = "S256"
 *   );
 *   // redirect user to authURL
 *
 *   // Step 3: exchange 'code' for tokens (optionally with PKCE code_verifier)
 *   var tokenResp = oDiscord.makeAccessTokenRequest(
 *     code = url.code
 *     // , code_verifier = "<original verifier if using PKCE>"
 *   );
 *
 *   // tokenResp should include access_token, token_type, expires_in, refresh_token (if provided)
 */
component displayname="Discord OAuth2 Provider" extends="oauth2" output="false" {

  /**
   * Constructor: sets Discord endpoints.
   * Discord authorize: https://discord.com/api/oauth2/authorize
   * Discord token:     https://discord.com/api/oauth2/token
   */
  public any function init(
    required string client_id,
    required string client_secret,
    required string redirect_uri
  ){
    super.init(
      client_id           = arguments.client_id,
      client_secret       = arguments.client_secret,
      redirect_uri        = arguments.redirect_uri,
      authEndpoint        = "https://discord.com/api/oauth2/authorize",
      accessTokenEndpoint = "https://discord.com/api/oauth2/token"
    );
    return this;
  }

  /**
   * Build the authorization URL for Discord.
   * @scope  array of scopes (space-separated in final URL)
   * @state  optional anti-CSRF token
   * @prompt optional (e.g., "consent"); Discord accepts standard OAuth prompts
   * @code_challenge / @code_challenge_method - PKCE support (S256 recommended)
   */
  public string function buildRedirectToAuthURL(
    array  scope = [],
    string state = "",
    string prompt = "",
    string response_type = "code",
    string code_challenge = "",
    string code_challenge_method = "S256"
  ){
    // Build query params expected by Discord
    var stParams = {
      response_type = response_type,
      client_id     = variables.client_id,
      redirect_uri  = variables.redirect_uri
    };

    if ( arrayLen( scope ) ) {
      stParams[ "scope" ] = arrayToList( scope, " " );
    }
    if ( len( state ) ) {
      stParams[ "state" ] = state;
    }
    if ( len( prompt ) ) {
      stParams[ "prompt" ] = prompt;
    }
    // Optional PKCE
    if ( len( code_challenge ) ) {
      stParams[ "code_challenge" ] = code_challenge;
      stParams[ "code_challenge_method" ] = code_challenge_method;
    }

    // Base component should have authEndpoint + helper to turn struct -> querystring
    // Fall back to simple build if no helper exists.
    if ( structKeyExists( this, "buildQueryString" ) ) {
      return variables.authEndpoint & "?" & buildQueryString( stParams );
    }
    // Minimal querystring builder
    var qs = [];
    for ( var k in stParams ) {
      qs.append( urlEncodedFormat( k ) & "=" & urlEncodedFormat( stParams[ k ] ) );
    }
    return variables.authEndpoint & "?" & arrayToList( qs, "&" );
  }

  /**
   * Exchange authorization code for tokens.
   * Adds Discord-required fields and passes any PKCE code_verifier via custom form fields.
   *
   * @code required authorization code from callback
   * @code_verifier optional PKCE verifier (if PKCE was used at authorize step)
   */
  public struct function makeAccessTokenRequest(
    required string code,
    string code_verifier = ""
  ){
    // Many providers in this repo pass extra form fields to the base method.
    // The core component (per README) supports sending custom form fields.
    // We'll include standard fields + optional PKCE verifier.
    var customFormFields = {
      grant_type   = "authorization_code",
      redirect_uri = variables.redirect_uri,
      client_id    = variables.client_id,
      client_secret= variables.client_secret
    };
    if ( len( code_verifier ) ) {
      customFormFields[ "code_verifier" ] = code_verifier;
    }

    // Delegate to core method for the actual HTTP call
    return super.makeAccessTokenRequest(
      code             = arguments.code,
      customFormFields = customFormFields
    );
  }

  /**
   * Optional: refresh access token (Discord supports refresh_token)
   * Passes required fields to base component.
   */
  public struct function refreshAccessToken( required string refresh_token ){
    var customFormFields = {
      grant_type    = "refresh_token",
      refresh_token = arguments.refresh_token,
      client_id     = variables.client_id,
      client_secret = variables.client_secret
    };
    // Base component likely posts to accessTokenEndpoint with form fields.
    return super.makeAccessTokenRequest(
      code             = "", // not used for refresh
      customFormFields = customFormFields
    );
  }
}
