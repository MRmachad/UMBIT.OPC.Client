using Opc.Ua;
using Opc.Ua.Client;
using Opc.Ua.Configuration;
using Opc.Ua.Client.ComplexTypes;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;

namespace UMBIT.OPC.Client.Services
{
    public class OpcNode
    {
        public string Id { get; set; } = "";
        public string Name { get; set; } = "";
        public bool HasChildren { get; set; }
        public string NodeClass { get; set; } = "";
    }

    public class OpcClientService
    {
        private ApplicationConfiguration _config;
        private Session? _session;
        private readonly ILogger<OpcClientService> _logger;

        public OpcClientService(ILogger<OpcClientService> logger)
        {
            _logger = logger;
            _config = CreateDefaultConfiguration();
        }

        private ApplicationConfiguration CreateDefaultConfiguration()
        {
            var config = new ApplicationConfiguration()
            {
                ApplicationName = "UMBIT OPC UA Client",
                ApplicationUri = Utils.Format(@"urn:{0}:UMBIT.OPC.Client", System.Net.Dns.GetHostName()),
                ApplicationType = ApplicationType.Client,
                SecurityConfiguration = new SecurityConfiguration
                {
                    ApplicationCertificate = new CertificateIdentifier { StoreType = @"Directory", StorePath = @"%CommonApplicationData%\OPC Foundation\CertificateStores\MachineDefault", SubjectName = "CN=UMBIT OPC Client, C=US, S=Arizona, O=OPC Foundation, DC=localhost" },
                    TrustedIssuerCertificates = new CertificateTrustList { StoreType = @"Directory", StorePath = @"%CommonApplicationData%\OPC Foundation\CertificateStores\UA Certificate Authorities" },
                    TrustedPeerCertificates = new CertificateTrustList { StoreType = @"Directory", StorePath = @"%CommonApplicationData%\OPC Foundation\CertificateStores\UA Applications" },
                    RejectedCertificateStore = new CertificateTrustList { StoreType = @"Directory", StorePath = @"%CommonApplicationData%\OPC Foundation\CertificateStores\RejectedCertificates" },
                    AutoAcceptUntrustedCertificates = true,
                    AddAppCertToTrustedStore = true
                },
                TransportConfigurations = new TransportConfigurationCollection(),
                TransportQuotas = new TransportQuotas { OperationTimeout = 15000 },
                ClientConfiguration = new ClientConfiguration { DefaultSessionTimeout = 60000 },
                TraceConfiguration = new TraceConfiguration()
            };
            return config;
        }

        public enum AuthMode
        {
            Anonymous,
            Username,
            Certificate
        }

        public async Task ConnectAsync(string url, AuthMode mode, string? username = null, string? password = null, string? certPath = null, string? privateKeyPath = null)
        {
            if (_session != null && _session.Connected)
            {
                await _session.CloseAsync();
            }

            await _config.ValidateAsync(ApplicationType.Client);

            if (_config.SecurityConfiguration.ApplicationCertificate.Certificate == null) { }

            var connectUrl = new Uri(url);
            EndpointDescription selectedEndpoint = null;

            try
            {
                using (var discovery = DiscoveryClient.Create(connectUrl))
                {
                    var endpoints = discovery.GetEndpoints(null);
                    if (mode == AuthMode.Anonymous)
                    {
                        selectedEndpoint = endpoints.FirstOrDefault(e => e.SecurityMode == MessageSecurityMode.None);
                        if (selectedEndpoint == null) selectedEndpoint = endpoints.FirstOrDefault();
                    }
                    else
                    {
                        selectedEndpoint = endpoints.OrderByDescending(e => e.SecurityLevel).FirstOrDefault();
                    }
                }
            }
            catch
            {
            }

            if (selectedEndpoint == null)
            {
                if (mode == AuthMode.Anonymous)
                {
                    selectedEndpoint = new EndpointDescription(connectUrl.ToString());
                    selectedEndpoint.SecurityMode = MessageSecurityMode.None;
                    selectedEndpoint.SecurityPolicyUri = SecurityPolicies.None;
                }
                else
                {
                    selectedEndpoint = new EndpointDescription(connectUrl.ToString());
                }
            }

            var endpointConfiguration = EndpointConfiguration.Create(_config);
            var endpoint = new ConfiguredEndpoint(null, selectedEndpoint, endpointConfiguration);

            _config.CertificateValidator.CertificateValidation += (s, e) => { e.Accept = true; };

            UserIdentity identity;
            switch (mode)
            {
                case AuthMode.Username:
                    if (string.IsNullOrEmpty(username)) throw new ArgumentException("Username required");
                    identity = new UserIdentity(new UserNameIdentityToken { UserName = username, DecryptedPassword = password ?? "" });
                    break;
                case AuthMode.Certificate:
                    if (string.IsNullOrEmpty(certPath)) throw new ArgumentException("Certificate required");
                    var cert = new X509Certificate2(certPath, privateKeyPath ?? "");
                    identity = new UserIdentity(cert);
                    break;
                case AuthMode.Anonymous:
                default:
                    identity = new UserIdentity(new AnonymousIdentityToken());
                    break;
            }

            _session = await Session.Create(_config, endpoint, false, "UMBIT OPC Client", 60000, identity, null);

            // Load Complex Type System to automatically decode ExtensionObjects
            try
            {
                var complexTypeSystem = new ComplexTypeSystem(_session);
                await complexTypeSystem.LoadAsync();
            }
            catch (Exception ex)
            {
                _logger.LogWarning($"Failed to load ComplexTypeSystem: {ex.Message}");
            }

        }

        public async Task<List<OpcNode>> BrowseAsync(string nodeId)
        {
            if (_session == null || !_session.Connected) return new List<OpcNode>();

            NodeId nodeToBrowse = string.IsNullOrEmpty(nodeId) ? ObjectIds.ObjectsFolder : NodeId.Parse(nodeId);

            ReferenceDescriptionCollection references;
            byte[] continuationPoint;

            _session.Browse(null, null, nodeToBrowse, 0u, BrowseDirection.Forward, ReferenceTypeIds.HierarchicalReferences, true, (uint)NodeClass.Variable | (uint)NodeClass.Object | (uint)NodeClass.Method | (uint)NodeClass.View, out continuationPoint, out references);

            var nodes = new List<OpcNode>();

            if (references != null)
            {
                AddNodes(nodes, references);
            }

            while (continuationPoint != null)
            {
                // BrowseNext with 5 args (RequestHeader, Release, CPs, out Results, out Diags)
                _session.BrowseNext(
                    null,
                    false,
                    new ByteStringCollection { continuationPoint },
                    out var browseResults,
                    out var diagnosticInfos);

                if (browseResults != null && browseResults.Count > 0 && browseResults[0].References != null)
                {
                    AddNodes(nodes, browseResults[0].References);
                }

                if (browseResults != null && browseResults.Count > 0 && browseResults[0].ContinuationPoint != null)
                {
                    continuationPoint = browseResults[0].ContinuationPoint;
                }
                else
                {
                    continuationPoint = null;
                }
            }

            return nodes;
        }

        private void AddNodes(List<OpcNode> nodes, ReferenceDescriptionCollection references)
        {
            foreach (var rd in references)
            {
                var normalizedId = ExpandedNodeId.ToNodeId(rd.NodeId, _session.NamespaceUris);
                nodes.Add(new OpcNode
                {
                    Id = normalizedId.ToString(),
                    Name = rd.DisplayName.Text,
                    NodeClass = rd.NodeClass.ToString(),
                    HasChildren = true
                });
            }
        }

        public async Task<DataValue?> ReadValueAsync(string nodeId)
        {
            if (_session == null || !_session.Connected) return null;
            return await _session.ReadValueAsync(NodeId.Parse(nodeId));
        }

        public async Task WriteValueAsync(string nodeId, string value)
        {
            if (_session == null || !_session.Connected) throw new Exception("Not connected");

            NodeId nId = NodeId.Parse(nodeId);

            var node = await _session.ReadNodeAsync(nId);
            var variableNode = node as VariableNode;

            if (variableNode == null) throw new Exception("Not a variable node");

            DataValue currentValue = await _session.ReadValueAsync(nId);
            object val = value;

            // Logic to handle Arrays and Complex Types
            if (currentValue != null && currentValue.Value != null)
            {
                var typeInfo = currentValue.WrappedValue.TypeInfo;
                Type targetType = currentValue.Value.GetType();

                if (typeInfo != null)
                {
                    // Handle Arrays
                    // Handle Arrays (Generic Approach for all types)
                    if (typeInfo.ValueRank != ValueRanks.Scalar)
                    {
                        try
                        {
                            var jsonNode = JsonNode.Parse(value);
                            if (jsonNode is JsonArray jsonArray)
                            {
                                Type elementType = targetType.GetElementType() ?? typeof(object);
                                Array newArray = Array.CreateInstance(elementType, jsonArray.Count);

                                // Prepare for ExtensionObject array handling if needed
                                ExtensionObject? templateExtObj = null;
                                if (elementType == typeof(ExtensionObject) && currentValue.Value is Array currArr && currArr.Length > 0)
                                {
                                    templateExtObj = currArr.GetValue(0) as ExtensionObject;
                                }

                                for (int i = 0; i < jsonArray.Count; i++)
                                {
                                    var itemNode = jsonArray[i];
                                    object? newItemVal = null;

                                    if (elementType == typeof(ExtensionObject) && templateExtObj != null && templateExtObj.Body != null)
                                    {
                                        // Special handling for ExtensionObject items
                                        if (itemNode is JsonObject itemObj)
                                        {
                                            itemObj.Remove("TypeId");
                                            itemObj.Remove("BinaryEncodingId");
                                            itemObj.Remove("XmlEncodingId");
                                            itemObj.Remove("Body");
                                        }

                                        var bodyType = templateExtObj.Body.GetType();
                                        var bodyJson = itemNode?.ToJsonString() ?? "{}";
                                        var newBody = System.Text.Json.JsonSerializer.Deserialize(bodyJson, bodyType);
                                        newItemVal = new ExtensionObject(templateExtObj.TypeId, newBody);
                                    }
                                    else
                                    {
                                        // Standard handling for primitives (byte, int, string)
                                        var itemJson = itemNode?.ToJsonString();
                                        if (itemJson != null)
                                        {
                                            // Works for Byte ("12"->12), Int, String ("foo"->foo), etc.
                                            newItemVal = System.Text.Json.JsonSerializer.Deserialize(itemJson, elementType);
                                        }
                                    }

                                    newArray.SetValue(newItemVal, i);
                                }
                                val = newArray;
                            }
                            else
                            {
                                // Not a JSON Array? Try standard deserialization fallback
                                val = System.Text.Json.JsonSerializer.Deserialize(value, targetType);
                            }
                        }
                        catch (Exception ex)
                        {
                            throw new Exception($"Failed to parse Array input: {ex.Message}");
                        }
                    }
                    // Handle ExtensionObject (Scalar)
                    else if (typeInfo.BuiltInType == BuiltInType.ExtensionObject)
                    {
                        try
                        {
                            var currentExtObj = (ExtensionObject)currentValue.Value;
                            if (currentExtObj != null && currentExtObj.Body != null)
                            {
                                // We expect the input JSON to be the Body properties (Simplified or matching Body structure)
                                // We attempt to deserialize strictly into the Body's type.
                                Type bodyType = currentExtObj.Body.GetType();

                                // Pre-process JSON to remove OPC UA metadata fields that break deserialization (ExpandedNodeId)
                                var jsonNode = JsonNode.Parse(value);
                                if (jsonNode is JsonObject jsonObj)
                                {
                                    jsonObj.Remove("TypeId");
                                    jsonObj.Remove("BinaryEncodingId");
                                    jsonObj.Remove("XmlEncodingId");
                                    jsonObj.Remove("Body");
                                }

                                var cleanedJson = jsonNode?.ToJsonString();
                                var newBody = System.Text.Json.JsonSerializer.Deserialize(cleanedJson ?? value, bodyType);

                                // Create new ExtensionObject with same TypeId but new Body
                                val = new ExtensionObject(currentExtObj.TypeId, newBody);
                            }
                            else
                            {
                                // If current is null, we can't infer body structure easily without ComplexTypeSystem help
                                // Fallback to previous attempt or throw
                                val = System.Text.Json.JsonSerializer.Deserialize(value, typeof(ExtensionObject));
                            }
                        }
                        catch (Exception ex)
                        {
                            throw new Exception($"Failed to parse ExtensionObject Body: {ex.Message}");
                        }
                    }
                    // Handle Primitives/Scalars
                    else
                    {
                        try
                        {
                            if (targetType == typeof(Guid)) val = Guid.Parse(value);
                            else if (targetType == typeof(string)) val = value;
                            else val = Convert.ChangeType(value, targetType);
                        }
                        catch
                        {
                            // Last resort attempt with JSON (e.g. for specialized structs if any)
                            try { val = System.Text.Json.JsonSerializer.Deserialize(value, targetType); }
                            catch { throw; }
                        }
                    }
                }
                else
                {
                    // Fallback to legacy C# reflection if TypeInfo is missing (rare)
                    if (targetType.IsArray)
                    {
                        val = System.Text.Json.JsonSerializer.Deserialize(value, targetType);
                    }
                    else
                    {
                        val = Convert.ChangeType(value, targetType);
                    }
                }
            }

            WriteValue valueToWrite = new WriteValue
            {
                NodeId = nId,
                AttributeId = Attributes.Value,
                Value = new DataValue(new Variant(val))
            };

            var response = await _session.WriteAsync(null, new WriteValueCollection { valueToWrite }, CancellationToken.None);
            if (StatusCode.IsBad(response.Results[0]))
            {
                throw new Exception($"Write Failed: {response.Results[0]}");
            }
        }
    }
}
