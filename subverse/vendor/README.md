# Report dependency

The interactive HTML report embeds the standalone UMD build of
[vis-network](https://www.npmjs.com/package/vis-network/v/10.0.2) 10.0.2.
This keeps the report independent of third-party servers.

The original npm file `standalone/umd/vis-network.min.js` has SHA-256
`92a2603c7125a249f1b61f3c3a316b4041ef47b32f4433484e3471f140f91485`.
The local copy includes the package's MIT license at the top and omits the
trailing source map link. Keep both changes when updating the library.
