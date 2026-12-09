const fs = require('node:fs');
const path = require('node:path');
const MiniCssExtractPlugin = require('mini-css-extract-plugin');

const distDir = path.resolve(__dirname, 'dist/client');

class EmitIndexHtmlPlugin {
  apply(compiler) {
    compiler.hooks.afterEmit.tap('EmitIndexHtmlPlugin', () => {
      fs.mkdirSync(distDir, { recursive: true });
      const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>SentinelLog — Mini SIEM &amp; Log Threat Analyzer</title>
    <link rel="stylesheet" href="/assets/main.css" />
  </head>
  <body>
    <div id="root"></div>
    <script type="module" src="/assets/main.js"></script>
  </body>
</html>
`;
      fs.writeFileSync(path.join(distDir, 'index.html'), html, 'utf-8');
    });
  }
}

module.exports = (_env, argv) => {
  const isProd = argv.mode === 'production';
  return {
    mode: isProd ? 'production' : 'development',
    entry: './src/client/main.tsx',
    output: {
      path: path.join(distDir, 'assets'),
      filename: 'main.js',
      clean: true
    },
    resolve: {
      extensions: ['.tsx', '.ts', '.js']
    },
    module: {
      rules: [
        {
          test: /\.tsx?$/,
          use: {
            loader: 'ts-loader',
            options: {
              configFile: path.resolve(__dirname, 'tsconfig.client.json')
            }
          },
          exclude: /node_modules/
        },
        {
          test: /\.css$/,
          use: [MiniCssExtractPlugin.loader, 'css-loader']
        }
      ]
    },
    plugins: [
      new MiniCssExtractPlugin({ filename: 'main.css' }),
      new EmitIndexHtmlPlugin()
    ],
    devtool: isProd ? false : 'source-map',
    stats: 'minimal'
  };
};
