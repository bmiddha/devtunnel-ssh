namespace Dtssh.Auth;

// ChildLifetime, which Proc uses to kill process trees, needs only this exception.
internal sealed class DtsshException(string message) : Exception(message);
