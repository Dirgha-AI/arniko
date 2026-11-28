using App.Alpha;
using App.Store;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddScoped<IPainter, App.Alpha.Painter>();
builder.Services.AddScoped<IExternalStore, EfStore>();
