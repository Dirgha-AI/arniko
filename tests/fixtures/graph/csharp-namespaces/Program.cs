using App.Base;
using App.Impl;
using App.Jobs;
using App.Service;
using App.Beta;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddScoped<IOrderService, OrderService>();
builder.Services.AddScoped<HandlerBase, SaveHandler>();
builder.Services.AddScoped<Repo, CachedRepo>();
// The implementation is written with its namespace and that namespace is not
// imported here. Reading the last segment instead resolved `Painter` through the
// `using App.Beta` above and bound the wrong class.
builder.Services.AddScoped<IPainter, App.Alpha.Painter>();
