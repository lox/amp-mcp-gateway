// Replace these public account settings before installing. CLIENT_IP must be
// the gateway's outbound IPv4 whitelisted in the matching Namecheap account.
// Enter ApiKey separately in the gateway credential field, never in this file.
const API_USER = "NC_USERNAME";
const USER_NAME = "NC_USERNAME";
const CLIENT_IP = "203.0.113.10";

export async function domains_list(args, ctx) {
  const response = await ctx.http.request({
    method: "POST",
    path: "/xml.response",
    form: {
      ApiUser: API_USER,
      UserName: USER_NAME,
      ClientIp: CLIENT_IP,
      Command: "namecheap.domains.getList",
      Page: String(args.page ?? 1),
      PageSize: String(args.pageSize ?? 20)
    },
    responseType: "text"
  });
  // Preserve native XML, including API errors returned with HTTP 200, warnings,
  // paging and exact identifiers. Consumers must inspect ApiResponse Status.
  return { status: response.status, xml: response.text };
}
