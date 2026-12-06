using System;
using System.Linq;
using System.Threading.Tasks;
using System.Xml.Linq;

namespace PSWSMan.Lib.Tests;

public class WSManCreateResponseTests
{
    [Test]
    public async Task Parse_FullResponse()
    {
        Guid messageId = Guid.NewGuid();
        Guid shellId = Guid.NewGuid();
        byte[] data = TestHelpers.Response(WSManAction.CreateResponse, messageId,
            TestHelpers.CreateResponseBody(shellId));

        WSManCreateResponse response = WSManCreateResponse.Parse(data, messageId);

        await Assert.That(response.ShellId).IsEqualTo(shellId);
        await Assert.That(response.ResourceUri).IsEqualTo(TestHelpers.ShellUri);

        XElement selector = response.Selectors.ToXml().Element(WSManNamespace.wsman + "Selector")!;
        await Assert.That(selector.Attribute("Name")?.Value).IsEqualTo("ShellId");
        await Assert.That(selector.Value).IsEqualTo(shellId.ToString().ToUpperInvariant());
    }

    [Test]
    public async Task Parse_ShellIdWithUuidPrefix()
    {
        Guid shellId = Guid.NewGuid();
        byte[] data = TestHelpers.Response(WSManAction.CreateResponse, null,
            new XElement(WSManNamespace.wst + "ResourceCreated",
                new XElement(WSManNamespace.wsa + "ReferenceParameters",
                    new XElement(WSManNamespace.wsman + "SelectorSet"))),
            new XElement(WSManNamespace.rsp + "Shell",
                new XElement(WSManNamespace.rsp + "ShellId", $"uuid:{shellId.ToString().ToLowerInvariant()}"),
                new XElement(WSManNamespace.rsp + "ResourceUri", TestHelpers.ShellUri)));

        WSManCreateResponse response = WSManCreateResponse.Parse(data);

        await Assert.That(response.ShellId).IsEqualTo(shellId);
        await Assert.That(response.ResourceUri).IsEqualTo(TestHelpers.ShellUri);
        await Assert.That(response.Selectors.ToXml().HasElements).IsFalse();
    }

    [Test]
    public async Task Parse_MissingSelectorSet()
    {
        byte[] data = TestHelpers.Response(WSManAction.CreateResponse, null,
            TestHelpers.CreateResponseBody(Guid.NewGuid(), includeSelectorSet: false));

        WSManProtocolException ex = Assert.Throws<WSManProtocolException>(() => WSManCreateResponse.Parse(data));

        await Assert.That(ex.Message).IsEqualTo("CreateResponse is missing the wsman:SelectorSet element");
    }

    [Test]
    public async Task Parse_MissingResourceCreated()
    {
        byte[] data = TestHelpers.Response(WSManAction.CreateResponse, null,
            TestHelpers.CreateResponseBody(Guid.NewGuid()).Skip(1).ToArray());

        WSManProtocolException ex = Assert.Throws<WSManProtocolException>(() => WSManCreateResponse.Parse(data));

        await Assert.That(ex.Message).IsEqualTo("CreateResponse is missing the wsman:SelectorSet element");
    }

    [Test]
    [Arguments("http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd", "ShellId")]
    [Arguments(TestHelpers.ShellUri, "ShellID")]
    public async Task Parse_ResourceCreatedOnly(string resourceUri, string selectorName)
    {
        Guid shellId = Guid.NewGuid();
        XElement resourceCreated = (XElement)TestHelpers.CreateResponseBody(shellId, resourceUri, includeShell: false)[0];
        XElement selector = resourceCreated.Descendants(WSManNamespace.wsman + "Selector").Single();
        selector.SetAttributeValue("Name", selectorName);
        selector.Value = $"uuid:{shellId}";

        WSManCreateResponse response = WSManCreateResponse.Parse(TestHelpers.Response(
            WSManAction.CreateResponse, null, resourceCreated));

        await Assert.That(response.ShellId).IsEqualTo(shellId);
        await Assert.That(response.ResourceUri).IsEqualTo(resourceUri);
        await Assert.That(response.Selectors.ToXml().Elements().Single().Value).IsEqualTo(selector.Value);
    }

    [Test]
    public async Task Parse_ShellWithPartialDetails()
    {
        Guid shellId = Guid.NewGuid();
        object[] body = TestHelpers.CreateResponseBody(shellId, includeResourceUri: false);
        ((XElement)body[1]).SetElementValue(WSManNamespace.rsp + "ShellId", $"uuid:{shellId}");

        WSManCreateResponse response = WSManCreateResponse.Parse(TestHelpers.Response(WSManAction.CreateResponse, null, body));

        await Assert.That(response.ShellId).IsEqualTo(shellId);
        await Assert.That(response.ResourceUri).IsEqualTo(TestHelpers.ShellUri);
    }

    [Test]
    [Arguments("ShellId", "b45bfb0c-acda-46bb-9da4-f866907ef774", "conflicting shell IDs")]
    [Arguments("ResourceUri", "http://schemas.microsoft.com/powershell/Custom", "conflicting resource URIs")]
    public async Task Parse_ConflictingShellDetails(string element, string value, string error)
    {
        object[] body = TestHelpers.CreateResponseBody(Guid.Empty);
        ((XElement)body[1]).SetElementValue(WSManNamespace.rsp + element, value);
        byte[] data = TestHelpers.Response(WSManAction.CreateResponse, null, body);

        WSManProtocolException ex = Assert.Throws<WSManProtocolException>(() => WSManCreateResponse.Parse(data));

        await Assert.That(ex.Message).Contains(error);
    }

    [Test]
    [Arguments("Selector", "ShellId")]
    [Arguments("ResourceURI", "ResourceURI")]
    public async Task Parse_IncompleteResourceCreatedWithoutShell(string element, string missingValue)
    {
        object[] body = TestHelpers.CreateResponseBody(Guid.NewGuid(), includeShell: false);
        ((XElement)body[0]).Descendants(WSManNamespace.wsman + element).Remove();
        byte[] data = TestHelpers.Response(WSManAction.CreateResponse, null, body);

        WSManProtocolException ex = Assert.Throws<WSManProtocolException>(() => WSManCreateResponse.Parse(data));

        await Assert.That(ex.Message).Contains(missingValue);
    }

    [Test]
    public async Task Parse_InvalidShellId()
    {
        byte[] data = TestHelpers.Response(WSManAction.CreateResponse, null,
            new XElement(WSManNamespace.wst + "ResourceCreated",
                new XElement(WSManNamespace.wsa + "ReferenceParameters",
                    new XElement(WSManNamespace.wsman + "SelectorSet"))),
            new XElement(WSManNamespace.rsp + "Shell",
                new XElement(WSManNamespace.rsp + "ShellId", "Runspace1"),
                new XElement(WSManNamespace.rsp + "ResourceUri", TestHelpers.ShellUri)));

        WSManProtocolException ex = Assert.Throws<WSManProtocolException>(() => WSManCreateResponse.Parse(data));

        await Assert.That(ex.Message).IsEqualTo("Failed to parse uuid value 'Runspace1'");
    }

    [Test]
    public async Task Parse_WrongAction()
    {
        byte[] data = TestHelpers.Response(WSManAction.CommandResponse, null,
            TestHelpers.CreateResponseBody(Guid.NewGuid()));

        WSManProtocolException ex = Assert.Throws<WSManProtocolException>(() => WSManCreateResponse.Parse(data));

        await Assert.That(ex.Message).StartsWith($"Expecting action '{WSManAction.CreateResponse}'");
    }

    [Test]
    public async Task Parse_AccessDeniedFault()
    {
        byte[] data = TestHelpers.Response(WSManAction.Fault, null, TestHelpers.Fault(
            code: "s:Sender",
            subCode: "w:AccessDenied",
            reason: "The WinRM client cannot process the request.",
            wsmanFaultCode: "5"));

        WSManFault ex = Assert.Throws<WSManFault>(() => WSManCreateResponse.Parse(data));

        await Assert.That(ex.WSManFaultCode).IsEqualTo((int?)5);
        await Assert.That(ex.SubCode).IsEqualTo("w:AccessDenied");
    }
}
