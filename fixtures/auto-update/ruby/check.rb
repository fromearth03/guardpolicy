require 'rexml/document'

doc = REXML::Document.new('<guard><status>ready</status></guard>')
raise 'Unexpected XML value' unless doc.root.elements['status'].text == 'ready'

puts 'Ruby dependency check passed'
