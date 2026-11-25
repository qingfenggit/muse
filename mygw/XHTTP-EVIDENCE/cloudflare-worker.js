export default {
  async fetch(request) {
    const target = new URL(request.url);
    target.protocol = "http:";
    target.hostname = "mygw-xhttp-origin-53feb3cad9.ad.us.ci";
    target.port = "18083";
    return fetch(new Request(target, request), { redirect: "manual" });
  }
};
