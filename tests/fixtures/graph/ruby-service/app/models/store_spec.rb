require 'spec_helper'

describe Store do
  it 'fetches' do
    expect(Store.fetch('42')).to eq('rows')
  end
end
