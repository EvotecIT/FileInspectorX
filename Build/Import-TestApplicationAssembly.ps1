function Import-TestApplicationAssembly([string] $ApplicationPath) {
    # Use the built application's dependency graph instead of PowerShell's loaded packages.
    if (-not ('FileInspectorXTestLoadContext' -as [type])) {
        Add-Type -TypeDefinition @"
using System.Reflection;
using System.Runtime.Loader;

public sealed class FileInspectorXTestLoadContext : AssemblyLoadContext
{
    private readonly AssemblyDependencyResolver resolver;

    public FileInspectorXTestLoadContext(string applicationPath)
    {
        resolver = new AssemblyDependencyResolver(applicationPath);
    }

    protected override Assembly Load(AssemblyName assemblyName)
    {
        string path = resolver.ResolveAssemblyToPath(assemblyName);
        return path == null ? null : LoadFromAssemblyPath(path);
    }
}
"@
    }

    $loadContext = [FileInspectorXTestLoadContext]::new($ApplicationPath)
    return $loadContext.LoadFromAssemblyPath($ApplicationPath)
}
