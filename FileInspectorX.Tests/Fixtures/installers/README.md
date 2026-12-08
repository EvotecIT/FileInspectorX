# Installer fixture

`signed-metadata.msi` is a synthetic WiX 4 package with a text payload and no
custom actions. Its package manufacturer is Fixture Manufacturer. Windows
SignTool signed it with a self-signed code-signing certificate whose subject is
`CN=MSI Fixture Publisher, O="Fixture, Co."`. The tests inspect the package
without installing it or trusting its certificate.
