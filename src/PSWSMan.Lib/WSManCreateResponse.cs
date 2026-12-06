using System;
using System.Xml.Linq;

namespace PSWSMan.Lib;

/// <summary>The response to a WinRS shell Create request.</summary>
public sealed class WSManCreateResponse : IWSManPayload<WSManCreateResponse>
{
    /// <summary>The selectors that identify the created shell.</summary>
    public SelectorSet Selectors { get; }

    /// <summary>The identifier of the created shell.</summary>
    public Guid ShellId { get; }

    /// <summary>The resource URI of the created shell.</summary>
    public string ResourceUri { get; }

    private WSManCreateResponse(SelectorSet selectors, Guid shellId, string resourceUri)
    {
        Selectors = selectors;
        ShellId = shellId;
        ResourceUri = resourceUri;
    }

    /// <inheritdoc />
    public static WSManCreateResponse Parse(ReadOnlySpan<byte> data, Guid? relatesTo = null)
    {
        XElement body = WSManEnvelope.Parse(data, relatesTo, WSManAction.CreateResponse);

        XElement? parameters = body.Element(WSManNamespace.wst + "ResourceCreated")
            ?.Element(WSManNamespace.wsa + "ReferenceParameters");
        XElement selectors = parameters?.Element(WSManNamespace.wsman + "SelectorSet")
            ?? throw new WSManProtocolException("CreateResponse is missing the wsman:SelectorSet element");

        XElement? shell = body.Element(WSManNamespace.rsp + "Shell");
        string? shellIdText = shell?.Element(WSManNamespace.rsp + "ShellId")?.Value;
        Guid? shellId = shellIdText is null ? null : WSManEnvelope.ParseUuid(shellIdText);
        foreach (XElement selector in selectors.Elements(WSManNamespace.wsman + "Selector"))
        {
            if (!string.Equals(selector.Attribute("Name")?.Value, "ShellId", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            Guid selectorId = WSManEnvelope.ParseUuid(selector.Value);
            if (shellId.HasValue && shellId.Value != selectorId)
            {
                throw new WSManProtocolException($"CreateResponse contains conflicting shell IDs '{shellId}' and '{selectorId}'");
            }
            shellId = selectorId;
        }

        string? shellUri = shell?.Element(WSManNamespace.rsp + "ResourceUri")?.Value.Trim();
        string? referenceUri = parameters?.Element(WSManNamespace.wsman + "ResourceURI")?.Value.Trim();
        if (shellUri is not null && referenceUri is not null && shellUri != referenceUri)
        {
            throw new WSManProtocolException($"CreateResponse contains conflicting resource URIs '{shellUri}' and '{referenceUri}'");
        }

        string? resourceUri = referenceUri ?? shellUri;
        if (shellId is null)
        {
            throw new WSManProtocolException("CreateResponse is missing the ShellId selector or rsp:ShellId element");
        }
        if (string.IsNullOrEmpty(resourceUri))
        {
            throw new WSManProtocolException("CreateResponse is missing the wsman:ResourceURI or rsp:ResourceUri element");
        }

        return new(new SelectorSet(selectors), shellId.Value, resourceUri);
    }
}
