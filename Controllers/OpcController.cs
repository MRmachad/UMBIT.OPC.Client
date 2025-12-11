using Microsoft.AspNetCore.Mvc;
using UMBIT.OPC.Client.Services;
using Opc.Ua;
using System.Text.Json.Nodes;

namespace UMBIT.OPC.Client.Controllers
{
    public class OpcController : Controller
    {
        private readonly OpcClientService _opcService;

        public OpcController(OpcClientService opcService)
        {
            _opcService = opcService;
        }

        [HttpPost]
        public async Task<IActionResult> Connect([FromForm] ConnectViewModel model)
        {
            try
            {
                OpcClientService.AuthMode mode = OpcClientService.AuthMode.Anonymous;
                if (!string.IsNullOrEmpty(model.AuthMode))
                {
                    Enum.TryParse(model.AuthMode, true, out mode);
                }

                string? certPath = null;
                string? keyPath = null;

                if (mode == OpcClientService.AuthMode.Certificate && model.CertificateFile != null)
                {
                    var tmpDir = Path.Combine(Path.GetTempPath(), "UMBIT_OPC_Client");
                    Directory.CreateDirectory(tmpDir);

                    certPath = Path.Combine(tmpDir, model.CertificateFile.FileName);
                    using (var stream = new FileStream(certPath, FileMode.Create))
                    {
                        await model.CertificateFile.CopyToAsync(stream);
                    }

                    if (model.PrivateKeyFile != null)
                    {
                        keyPath = Path.Combine(tmpDir, model.PrivateKeyFile.FileName);
                        using (var stream = new FileStream(keyPath, FileMode.Create))
                        {
                            await model.PrivateKeyFile.CopyToAsync(stream);
                        }
                    }
                }

                await _opcService.ConnectAsync(model.Url, mode, model.Username, model.Password, certPath, keyPath);
                return Ok(new { success = true });
            }
            catch (Exception ex)
            {
                return BadRequest(new { success = false, message = ex.Message });
            }
        }

        [HttpGet]
        public async Task<IActionResult> Browse(string nodeId)
        {
            try
            {
                // Returns List<OpcNode>
                var opcNodes = await _opcService.BrowseAsync(nodeId);

                // Config for jsTree
                var nodes = opcNodes.Select(r => new
                {
                    id = r.Id,
                    text = r.Name,
                    children = r.HasChildren // jsTree uses 'children' boolean to show expander
                });
                return Ok(nodes);
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = ex.Message });
            }
        }

        [HttpGet]
        public async Task<IActionResult> Read(string nodeId)
        {
            try
            {
                var val = await _opcService.ReadValueAsync(nodeId);

                string valueStr = "null";
                if (val != null && val.Value != null)
                {
                    Type t = val.Value.GetType();
                    // Check if simple type (Primitive, String, Date, Guid, Enum)
                    if ((t.IsPrimitive || t == typeof(string) || t == typeof(DateTime) || t == typeof(Guid) || t == typeof(decimal) || t.IsEnum) && !t.IsArray)
                    {
                        valueStr = val.Value.ToString();
                    }
                    else
                    {
                        // Serialization for Arrays, ExtensionObjects, etc.
                        try
                        {
                            var opts = new System.Text.Json.JsonSerializerOptions { WriteIndented = true };

                            // Special handling for Byte[] to avoid Base64 string
                            if (val.Value is byte[] byteArr)
                            {
                                valueStr = System.Text.Json.JsonSerializer.Serialize(byteArr.Select(b => (int)b).ToArray(), opts);
                            }
                            else
                            {
                                var node = System.Text.Json.JsonSerializer.SerializeToNode(val.Value, opts);
                                var cleaned = CleanJson(node);
                                valueStr = cleaned?.ToJsonString(opts) ?? "null";
                            }
                        }
                        catch (Exception jsonEx)
                        {
                            valueStr = $"Error serializing {t.Name}: {jsonEx.Message}";
                        }
                    }
                }

                return Ok(new
                {
                    value = valueStr,
                    statusCode = val?.StatusCode.ToString() ?? "Bad",
                    sourceTimestamp = val?.SourceTimestamp,
                    dataType = val?.WrappedValue.TypeInfo?.BuiltInType.ToString() ?? "Unknown"
                });
            }
            catch (Exception ex)
            {
                return BadRequest(new { message = ex.Message });
            }
        }

        private System.Text.Json.Nodes.JsonNode? CleanJson(System.Text.Json.Nodes.JsonNode? node)
        {
            if (node is System.Text.Json.Nodes.JsonObject obj)
            {
                // If "Body" exists, promote it (unwrap)
                if (obj.ContainsKey("Body"))
                {
                    var body = obj["Body"];
                    obj.Remove("Body"); // Detach from parent to allow return
                    // Recursively clean the body
                    return CleanJson(body);
                }

                // Remove unwanted metadata keys
                var keysToRemove = obj.Select(x => x.Key)
                                      .Where(k => k.StartsWith("TypeId") ||
                                                  k.StartsWith("Encoding") ||
                                                  k.Equals("BinaryEncodingId") ||
                                                  k.Equals("XmlEncodingId") ||
                                                  k.Equals("StructureType") ||
                                                  k.Equals("ServerIndex") ||
                                                  k.Equals("NamespaceUri") ||
                                                  k.Equals("IsNull") ||
                                                  k.Equals("IsAbsolute") ||
                                                  k.Equals("IdType") ||
                                                  k.Equals("Identifier"))
                                      .ToList();

                foreach (var key in keysToRemove)
                {
                    obj.Remove(key);
                }

                // Recurse children
                // Convert to list to avoid modification exception during iteration
                foreach (var kvp in obj.ToList())
                {
                    var child = kvp.Value;
                    var cleanedChild = CleanJson(child);

                    // Replace if changed (though reference handling in JsonNodes is tricky, replacement ensures link)
                    if (cleanedChild != child)
                    {
                        obj[kvp.Key] = cleanedChild;
                    }
                }

                return obj;
            }
            else if (node is System.Text.Json.Nodes.JsonArray arr)
            {
                for (int i = 0; i < arr.Count; i++)
                {
                    var item = arr[i];
                    var cleanedItem = CleanJson(item);
                    if (cleanedItem != item)
                    {
                        arr[i] = cleanedItem;
                    }
                }
                return arr;
            }
            return node;
        }

        [HttpPost]
        public async Task<IActionResult> Write(string nodeId, string value)
        {
            try
            {
                await _opcService.WriteValueAsync(nodeId, value);
                return Ok(new { success = true });
            }
            catch (Exception ex)
            {
                return BadRequest(new { success = false, message = ex.Message });
            }
        }
    }

    public class ConnectViewModel
    {
        public string Url { get; set; }
        public string AuthMode { get; set; }
        public string? Username { get; set; }
        public string? Password { get; set; }
        public IFormFile? CertificateFile { get; set; }
        public IFormFile? PrivateKeyFile { get; set; }
    }
}
