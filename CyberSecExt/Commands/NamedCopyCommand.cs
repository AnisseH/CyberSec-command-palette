using Microsoft.CommandPalette.Extensions;
using Microsoft.CommandPalette.Extensions.Toolkit;
using Windows.ApplicationModel.DataTransfer;

namespace CyberSecExt.Commands;

internal sealed partial class NamedCopyCommand : InvokableCommand
{
    private readonly string _text;
    private readonly string _label;

    public NamedCopyCommand(string text, string label)
    {
        _text = text;
        _label = label;
    }

    public override string Name => _label;
    public override IconInfo Icon => new("");

    public override CommandResult Invoke()
    {
        var package = new DataPackage();
        package.SetText(_text);
        Clipboard.SetContent(package);
        return CommandResult.ShowToast("Copied to clipboard");
    }
}
