using App.Store;
using Microsoft.AspNetCore.Mvc;

namespace App.Http;

[ApiController]
[Route("store")]
public class StoreController : ControllerBase
{
    private readonly IExternalStore _store;

    public StoreController(IExternalStore store)
    {
        _store = store;
    }

    [HttpGet("get")]
    public IActionResult Get() => Ok(_store.Get(Request.Query["key"].ToString()));
}
