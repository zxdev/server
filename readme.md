<!-- markframe:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/hero.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/hero-light.svg"/><img src="./brand/readme/hero.svg" width="100%" alt="server -- Auto-TLS Go server with graceful shutdown."/></picture>
</p>

<p align="center">
  <a href="#configuration"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-configuration.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-configuration-light.svg"/><img src="./brand/readme/nav-configuration.svg" alt="Configuration"/></picture></a>&nbsp;
  <a href="#authentication"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-authentication.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-authentication-light.svg"/><img src="./brand/readme/nav-authentication.svg" alt="Authentication"/></picture></a>&nbsp;
  <a href="server.go"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-source-server-go.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-source-server-go-light.svg"/><img src="./brand/readme/nav-source-server-go.svg" alt="Source (server.go)"/></picture></a>&nbsp;
  <a href="LICENSE"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/nav-license.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/nav-license-light.svg"/><img src="./brand/readme/nav-license.svg" alt="License"/></picture></a>
</p>

<p align="center">
  <a href="#configuration"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-zero-config-local-fqdn-modes.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-zero-config-local-fqdn-modes-light.svg"/><img src="./brand/readme/card-zero-config-local-fqdn-modes.svg" width="48.8%" alt="Zero-Config Local &amp; FQDN Modes"/></picture></a>&nbsp;
  <a href="#authentication"><picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/card-user-credentials-or-rolling-tokens.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/card-user-credentials-or-rolling-tokens-light.svg"/><img src="./brand/readme/card-user-credentials-or-rolling-tokens.svg" width="48.8%" alt="User Credentials or Rolling Tokens"/></picture></a>
</p>

---
<!-- markframe:end -->

This starts a http or an http/https server using Let's Encrypt certificates which auto renew via acme controller. 

Uses graceful shutdown when it's time to die, meaning in-flight connections finish and are not dropped in the middle of the request while new requests are rejected during the shutdown process. 

<!-- markframe:block:server-layers:start -->
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/diagram-server-layers.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/diagram-server-layers-light.svg"/><img src="./brand/readme/diagram-server-layers.svg" width="100%" alt="ZXDEV/SERVER RUNTIME STACK -- TLS &amp; INGRESS / AUTH &amp; ROUTER / LIFECYCLE"/></picture>
</p>
<!-- markframe:block:server-layers:end -->

<!-- markframe:block:sec-config:start -->
<a id="configuration"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-config.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-config-light.svg"/><img src="./brand/readme/section-sec-config.svg" width="100%" alt="01 -- Configuration"/></picture>
</p>
<!-- markframe:block:sec-config:end -->

```golang

// Server structure; supports the zxdev/env package
type Server struct {
	Host     string `env:"require" default:"localhost" help:"localhost or FQDN"`
	Mirror   bool   `default:"false" help:"http request policy [mirror, 400]"`
	CertPath string `default:"/var/certs"`
	opt      *http.Server
}

```

The default configuration is ```http``` on ```localhost:1455```, however when a FQDN (eg. example.com) is configured as a HOST paramater, then requests will be served based on an https server and follow the server.Mirror policy. 

* server.Mirror = true responsed on port 80 or 443.
* server.Mirror = false returns 400 response codes for http requests requiring port 443 connections

<!-- markframe:block:sec-auth:start -->
<a id="authentication"></a>
<p align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="./brand/readme/section-sec-auth.svg"/><source media="(prefers-color-scheme: light)" srcset="./brand/readme/section-sec-auth-light.svg"/><img src="./brand/readme/section-sec-auth.svg" width="100%" alt="02 -- Authentication"/></picture>
</p>
<!-- markframe:block:sec-auth:end -->

*	```authkey``` is a simple user:pass based system and middleware with supporting management endpoints
*	```passkey``` is an interval based rolling token generation system with middleware for machine-to-machine communication based on the shared secret concept of RFC 4226 standards
	* For passkey manual api tesing a passkey generator ```go build cmd/pkgen.go``` is provided to obtain the current passkey which can be used from the shell ```curl -H token:$(./pkgen AW6TJVTYMAYJXLWFW2WWJ6D3Q5B2AY25) http://localhost:1455/demo``` for command line testing

See the ```example``` folder for the following working sample that integrates both auth types; shown here for reference.

```golang


	type params struct {
		Secret  string `help:"passKey shared secret"`
		AuthKey string `help:"authKey filename"`
	}

	// bootstrap
	var srv server.Server
	var param params
	paths := env.NewEnv(&param, &srv)
	grace := env.NewGraceful()

	// handlers; default public
	router := server.Public(server.Heartbeat, nil, nil)

	// auth; showing both configuration types
	switch {
	case len(param.Secret) > 0:

		pk := auth.NewPassKey(param.Secret)
		if pk == nil { 
			pk = auth.NewPassKey(nil)
			log.Println("tokens:", pk.Tokens())  // token set
			log.Println("passkey:", pk.Secret()) // to stderr
			fmt.Fprintln(os.Stdout, pk.Secret()) // to stdout; 
		}
		private(pk, router)
		grace.Manager(pk) // pk.Start; roll timer

	case len(param.AuthKey) > 0:

		param.AuthKey = env.Dir(paths.Srv, "conf", param.AuthKey)
		ak := auth.NewAuthKey(&param.AuthKey, router) // .Silent() .User("bob","I'mBobI'mBobI'mBob")
		private(ak, router)

	default:

		log.Println("alert: no auth system configured")
		return
	}

	grace.Manager(srv.Configure(&http.Server{
		Handler:           router,
		ReadHeaderTimeout: time.Second * 5,
		ReadTimeout:       time.Second * 10,
		WriteTimeout:      time.Second * 30,
	}))
	grace.Done()
	grace.Wait()

```

PassKey client configuration

```golang

	type params struct {
		Secret  string `help:"passKey shared secret"`
	}

	// showing the client passkey configuration for
	// authentication with a passkey; remote server
	pkc := auth.NewClient(param.Secret)
	pkc.Start(ctx) // start roll timer
	// ...
	r.Header.Set("token", pkc.Current())


```


Generate/Save/Load a shared secret from a file for testing purposes


```shell
	# generate a new shared secret for passKey
	# and write the secret to a local file; start server
	go run example/main.go -secret gen > sandbox/secret 

	# use a shared secret from a local file; start server
	go run example/main.go -secret $(cat sandbox/secret)

	# client testing example using the pkgen passkey token generator
	# with a shared secret to generate the current token; also reads
	# the shared secret from a local file for pkgen to use
	curl -i -H token:$(sandbox/pkgen $(cat sandbox/secret)) http://localhost:1455/demo
	HTTP/1.1 200 OK
	Auth: success
	Date: Mon, 15 Apr 2024 20:19:45 GMT
	Content-Length: 0

```

---

<div align="center">

<sub>Visual modules rendered with [markframe](https://github.com/grassclaw/markframe)</sub>

</div>