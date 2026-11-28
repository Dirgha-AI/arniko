using App.Alpha;
using App.Beta;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddScoped<App.Alpha.IPainter, App.Alpha.Painter>();
builder.Services.AddScoped<App.Beta.IPainter, App.Beta.Painter>();
